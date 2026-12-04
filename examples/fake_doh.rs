//! A local DoH upstream for benchmarks: answers every query at once, without the network.
//!
//! `cargo run --release --example fake_doh -- <port>` serves `POST /dns-query` over plain
//! HTTP on 127.0.0.1. An A query gets two public addresses with TTL 300, so GeoIP lookups
//! on the answer find a country; any other type gets an empty NOERROR.

use anyhow::{Context, Result};
use axum::Router;
use axum::body::Bytes;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use hickory_proto::op::{Message, MessageType};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{RData, Record, RecordType};
use hickory_proto::serialize::binary::BinDecodable;
use std::net::Ipv4Addr;

const ANSWERS: [Ipv4Addr; 2] = [Ipv4Addr::new(223, 5, 5, 5), Ipv4Addr::new(1, 1, 1, 1)];

#[tokio::main]
async fn main() -> Result<()> {
    let port: u16 = std::env::args()
        .nth(1)
        .context("usage: fake_doh <port>")?
        .parse()
        .context("port must be a number")?;
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port)).await?;
    println!("fake_doh listening on 127.0.0.1:{port}");
    axum::serve(listener, Router::new().route("/dns-query", post(answer))).await?;
    Ok(())
}

async fn answer(body: Bytes) -> Response {
    let Ok(request) = Message::from_bytes(&body) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let mut response = Message::new();
    response
        .set_id(request.id())
        .set_message_type(MessageType::Response)
        .set_op_code(request.op_code())
        .set_recursion_desired(request.recursion_desired())
        .set_recursion_available(true)
        .add_queries(request.queries().to_vec());
    if let Some(query) = request.queries().first()
        && query.query_type() == RecordType::A
    {
        for ip in ANSWERS {
            response.add_answer(Record::from_rdata(
                query.name().clone(),
                300,
                RData::A(A(ip)),
            ));
        }
    }
    match response.to_vec() {
        Ok(bytes) => ([(header::CONTENT_TYPE, "application/dns-message")], bytes).into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}
