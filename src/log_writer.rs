//! Log output that keeps queries off the stdout lock and out of write syscalls.
//!
//! A log line is appended to a shared buffer under a short lock that is never held across
//! a write to stdout. A background thread flushes the buffer every `FLUSH_INTERVAL`: it
//! swaps the buffer for an empty one and writes it out, so many lines go out in one write.
//! Warnings and errors are flushed at once, so a crash right after one still shows it. An
//! info line waits on stdout only when it fills the buffer past `MAX_PENDING`.

use std::io::{self, Stdout, Write};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use tracing::{Level, Metadata};
use tracing_subscriber::fmt::MakeWriter;

/// Longest an info line waits in the buffer before it is written out.
const FLUSH_INTERVAL: Duration = Duration::from_millis(100);

/// Buffered bytes past which the thread writing a line flushes the buffer itself, so a
/// stdout that stopped reading holds back the writers instead of filling memory.
const MAX_PENDING: usize = 4 << 20;

/// The buffer every log line is written to; clones share it.
pub struct LogWriter<W: Write = Stdout> {
    shared: Arc<Buffered<W>>,
}

struct Buffered<W> {
    /// Lines not flushed yet.
    pending: Mutex<Vec<u8>>,
    sink: Mutex<Sink<W>>,
}

/// The output and the buffer that last went out through it. A flush swaps that buffer
/// with `pending`, so the two buffers keep their capacity (up to `MAX_PENDING`) instead
/// of growing from empty after every flush.
struct Sink<W> {
    out: W,
    spare: Vec<u8>,
}

impl<W: Write> Clone for LogWriter<W> {
    fn clone(&self) -> Self {
        Self {
            shared: self.shared.clone(),
        }
    }
}

impl LogWriter {
    /// A writer to stdout, with a thread that flushes it every `FLUSH_INTERVAL`.
    pub fn stdout() -> io::Result<Self> {
        let writer = Self::new(io::stdout());
        let flusher = writer.clone();
        std::thread::Builder::new()
            .name("log-flush".to_string())
            .spawn(move || {
                loop {
                    std::thread::sleep(FLUSH_INTERVAL);
                    // A failed stdout has nowhere to report to; its lines are dropped.
                    let _ = flusher.flush();
                }
            })?;
        Ok(writer)
    }
}

impl<W: Write> LogWriter<W> {
    fn new(out: W) -> Self {
        Self {
            shared: Arc::new(Buffered {
                pending: Mutex::new(Vec::new()),
                sink: Mutex::new(Sink {
                    out,
                    spare: Vec::new(),
                }),
            }),
        }
    }

    /// A guard that writes out every buffered line when dropped.
    pub fn flush_on_drop(&self) -> FlushOnDrop<W> {
        FlushOnDrop(self.clone())
    }

    /// Append one whole line; true when the buffer has grown past `MAX_PENDING`.
    fn append(&self, line: &[u8]) -> bool {
        let mut pending = lock(&self.shared.pending);
        pending.extend_from_slice(line);
        pending.len() >= MAX_PENDING
    }

    /// Write out every buffered line. The buffer is swapped out while the output is held,
    /// so buffers go out in the order they were swapped out, and a line appended before
    /// this call is out when it returns (written here, or by the flush this one waited for).
    fn flush(&self) -> io::Result<()> {
        let mut sink = lock(&self.shared.sink);
        let Sink { out, spare } = &mut *sink;
        // Empty unless a write panicked midway; its lines are dropped, not written twice
        spare.clear();
        std::mem::swap(spare, &mut *lock(&self.shared.pending));
        if spare.is_empty() {
            return Ok(());
        }
        // A failed write drops its lines too
        let written = out.write_all(spare).and_then(|()| out.flush());
        spare.clear();
        // Keep the capacity of a steady stream of lines, not of a burst past the limit
        spare.shrink_to(MAX_PENDING);
        written
    }
}

/// Writes out every buffered line when dropped, so lines logged just before `main` returns
/// (such as the startup lines before a startup error) are not lost with the process.
pub struct FlushOnDrop<W: Write = Stdout>(LogWriter<W>);

impl<W: Write> Drop for FlushOnDrop<W> {
    fn drop(&mut self) {
        // Nowhere to report a failed stdout this late; its lines are dropped.
        let _ = self.0.flush();
    }
}

/// A poisoned lock only means a thread panicked mid-write; what it guards stays usable.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// One log line's writer: appends to the buffer, and flushes it when `flush_now`.
pub struct LineWriter<'a, W: Write> {
    writer: &'a LogWriter<W>,
    flush_now: bool,
}

impl<W: Write> Write for LineWriter<'_, W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.write_all(buf)?;
        Ok(buf.len())
    }

    /// `tracing_subscriber` writes each line with one `write_all`, so a line is appended
    /// under one lock and never split between two threads.
    fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        let full = self.writer.append(buf);
        if self.flush_now || full {
            self.writer.flush()?;
        }
        Ok(())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.writer.flush()
    }
}

impl<'a, W: Write + 'a> MakeWriter<'a> for LogWriter<W> {
    type Writer = LineWriter<'a, W>;

    fn make_writer(&'a self) -> Self::Writer {
        LineWriter {
            writer: self,
            flush_now: false,
        }
    }

    fn make_writer_for(&'a self, meta: &Metadata<'_>) -> Self::Writer {
        LineWriter {
            writer: self,
            // In tracing, a level compares lower the more severe it is
            flush_now: *meta.level() <= Level::WARN,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tracing::{info, warn};

    /// What reached the writer's output, shared with the test.
    #[derive(Clone, Default)]
    struct Output(Arc<Mutex<Vec<u8>>>);

    impl Write for Output {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl Output {
        fn text(&self) -> String {
            String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
        }
    }

    #[test]
    fn info_waits_for_a_flush_and_a_warning_writes_everything_at_once() {
        let output = Output::default();
        let writer = LogWriter::new(output.clone());
        let subscriber = tracing_subscriber::fmt()
            .with_writer(writer.clone())
            .with_ansi(false)
            .finish();

        tracing::subscriber::with_default(subscriber, || {
            info!("first answer");
            assert_eq!(output.text(), "", "an info line stays in the buffer");

            warn!("upstream failed");
            let text = output.text();
            assert!(text.contains("first answer"), "{text}");
            assert!(text.contains("upstream failed"), "{text}");

            info!("second answer");
            assert!(!output.text().contains("second answer"));
            writer.flush().unwrap();
            assert!(output.text().contains("second answer"));
        });
    }

    #[test]
    fn dropping_the_guard_writes_out_the_buffered_lines() {
        let output = Output::default();
        let writer = LogWriter::new(output.clone());
        let guard = writer.flush_on_drop();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(writer)
            .with_ansi(false)
            .finish();

        tracing::subscriber::with_default(subscriber, || info!("starting"));
        assert_eq!(output.text(), "");
        drop(guard);
        assert!(output.text().contains("starting"));
    }

    /// An output whose first write fails.
    struct FailsOnce {
        output: Output,
        failed: bool,
    }

    impl Write for FailsOnce {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if !self.failed {
                self.failed = true;
                return Err(io::Error::other("stdout closed"));
            }
            self.output.write(buf)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn each_flush_writes_only_the_lines_since_the_last_one() {
        let output = Output::default();
        let writer = LogWriter::new(FailsOnce {
            output: output.clone(),
            failed: false,
        });
        let mut line = writer.make_writer();

        line.write_all(b"lost\n").unwrap();
        assert!(writer.flush().is_err());
        line.write_all(b"first\n").unwrap();
        writer.flush().unwrap();
        line.write_all(b"second\n").unwrap();
        writer.flush().unwrap();
        writer.flush().unwrap();

        assert_eq!(output.text(), "first\nsecond\n");
    }

    #[test]
    fn an_info_line_does_not_wait_while_the_output_is_being_written() {
        let output = Output::default();
        let writer = LogWriter::new(output.clone());
        let stuck_output = lock(&writer.shared.sink);

        let (done, finished) = std::sync::mpsc::channel();
        let line_writer = writer.clone();
        std::thread::spawn(move || {
            line_writer.make_writer().write_all(b"an answer\n").unwrap();
            done.send(()).unwrap();
        });
        finished
            .recv_timeout(Duration::from_secs(5))
            .expect("the info line waited for the output");

        drop(stuck_output);
        writer.flush().unwrap();
        assert_eq!(output.text(), "an answer\n");
    }

    #[test]
    fn an_info_line_does_not_wait_behind_a_warning_waiting_for_the_output() {
        let output = Output::default();
        let writer = LogWriter::new(output.clone());
        let stuck_output = lock(&writer.shared.sink);

        let warner = writer.clone();
        let warning = std::thread::spawn(move || {
            let mut line = warner.make_writer();
            line.flush_now = true;
            line.write_all(b"upstream failed\n").unwrap();
        });
        // Wait until the warning is buffered and waiting for the output
        while lock(&writer.shared.pending).is_empty() {
            std::thread::yield_now();
        }

        let (done, finished) = std::sync::mpsc::channel();
        let info = writer.clone();
        std::thread::spawn(move || {
            info.make_writer().write_all(b"an answer\n").unwrap();
            done.send(()).unwrap();
        });
        finished
            .recv_timeout(Duration::from_secs(5))
            .expect("the info line waited behind the warning");

        drop(stuck_output);
        warning.join().unwrap();
        assert_eq!(output.text(), "upstream failed\nan answer\n");
    }

    #[test]
    fn a_full_buffer_is_written_out_by_the_line_that_fills_it_in_order() {
        let output = Output::default();
        let writer = LogWriter::new(output.clone());
        let line = vec![b'x'; MAX_PENDING / 2];

        writer.make_writer().write_all(b"first\n").unwrap();
        writer.make_writer().write_all(&line).unwrap();
        assert_eq!(output.text(), "");
        writer.make_writer().write_all(&line).unwrap();

        let text = output.text();
        assert!(text.starts_with("first\nxx"));
        assert_eq!(text.len(), "first\n".len() + MAX_PENDING);
    }

    #[test]
    fn a_burst_past_the_limit_does_not_keep_its_memory() {
        let writer = LogWriter::new(Output::default());
        let stuck_output = lock(&writer.shared.sink);
        // Lines appended while the output is stuck can pile up past the limit
        writer.append(&vec![b'x'; MAX_PENDING + MAX_PENDING / 2]);
        drop(stuck_output);

        writer.flush().unwrap();

        assert!(lock(&writer.shared.sink).spare.capacity() <= MAX_PENDING);
        assert!(lock(&writer.shared.pending).capacity() <= MAX_PENDING);
    }
}
