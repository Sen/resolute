//! Log output that keeps queries off the stdout lock and out of write syscalls.
//!
//! A log line is copied into a shared buffer under a short lock; a background thread
//! writes the buffer out every `FLUSH_INTERVAL`, so many lines go out in one write.
//! Warnings and errors are written at once, so a crash right after one still shows it.

use std::io::{self, BufWriter, Stdout, Write};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use tracing::{Level, Metadata};
use tracing_subscriber::fmt::MakeWriter;

/// Longest an info line waits in the buffer before it is written out.
const FLUSH_INTERVAL: Duration = Duration::from_millis(100);

/// The buffer every log line is written to; clones share it.
pub struct LogWriter<W: Write = Stdout> {
    buffer: Arc<Mutex<BufWriter<W>>>,
}

impl<W: Write> Clone for LogWriter<W> {
    fn clone(&self) -> Self {
        Self {
            buffer: self.buffer.clone(),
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
                    // A failed stdout has nowhere to report to; the next flush tries again.
                    let _ = flusher.lock().flush();
                }
            })?;
        Ok(writer)
    }
}

impl<W: Write> LogWriter<W> {
    fn new(out: W) -> Self {
        Self {
            buffer: Arc::new(Mutex::new(BufWriter::new(out))),
        }
    }

    /// A poisoned lock only means a thread panicked mid-write; the buffer stays usable.
    fn lock(&self) -> MutexGuard<'_, BufWriter<W>> {
        self.buffer.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// One log line's writer: writes into the buffer, and flushes it when `flush_now`.
pub struct LineWriter<'a, W: Write> {
    writer: &'a LogWriter<W>,
    flush_now: bool,
}

impl<W: Write> Write for LineWriter<'_, W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.writer.lock().write(buf)
    }

    /// `tracing_subscriber` writes each line with one `write_all`, so this holds the lock
    /// once per line and never splits a line between two threads.
    fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        let mut buffer = self.writer.lock();
        buffer.write_all(buf)?;
        if self.flush_now {
            buffer.flush()?;
        }
        Ok(())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.writer.lock().flush()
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
            writer.lock().flush().unwrap();
            assert!(output.text().contains("second answer"));
        });
    }
}
