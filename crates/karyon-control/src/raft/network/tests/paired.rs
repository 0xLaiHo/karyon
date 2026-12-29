use super::*;
use tokio::sync::oneshot;

#[tokio::test]
async fn one_index_bound_reply_covers_only_the_matching_post_flush_probe() {
    for position in [[1, 1, 1], [1, 1, 2], [2, 1, 1], [1, 2, 1]] {
        let (listener, mut client) = peer().await;
        let (ready, flushed) = oneshot::channel();
        let server = async {
            let mut stream = accept_buffered(&listener).await;
            let raw: serde_json::Value = read_frame(&mut stream).await.unwrap();
            assert_eq!(raw["AppendEntries"]["pair"], true);
            // Legacy OpenRaft ignores the optional request field.
            let legacy: AppendEntriesRequest<KaryonRaftTypeConfig> =
                serde_json::from_value(raw["AppendEntries"].clone()).unwrap();
            assert_eq!(legacy.entries, pending_entry().entries);
            ready.send(()).unwrap();
            assert_eq!(read_append(&mut stream).await.prev_log_id, Some(log_id(1)));
            write_frame(&mut stream, &serde_json::json!({"Paired":position}))
                .await
                .unwrap();
            if position == [1, 1, 1] {
                assert_eq!(read_append(&mut stream).await.vote, heartbeat(2).vote);
                reply(&mut stream, AppendEntriesResponse::Conflict).await;
            }
        };
        let client = async {
            let opts = || RPCOption::new(Duration::from_secs(2));
            let result = client
                .append_entries_pipelined(pending_entry(), opts(), flushed)
                .await;
            if position == [1, 1, 1] {
                assert_eq!(result.unwrap(), AppendEntriesResponse::Success);
                assert_eq!(
                    client.append_entries(heartbeat(2), opts()).await.unwrap(),
                    AppendEntriesResponse::Conflict
                );
            } else {
                assert!(matches!(result, Err(RPCError::Network(_))));
            }
        };
        let (_, res) = tokio::join!(client, tokio::time::timeout(Duration::from_secs(3), server));
        res.unwrap();
    }
}

fn opted_in(paired: bool) -> parallel::WireAppend {
    let mut raw = serde_json::to_value(pending_entry()).unwrap();
    if paired {
        raw["pair"] = true.into();
    }
    serde_json::from_value(raw).unwrap()
}

#[tokio::test]
async fn paired_append_shortens_success_but_preserves_two_independent_raft_checks() {
    use AppendEntriesResponse::Success;
    for paired in [false, true] {
        let (server, mut peer) = tokio::io::duplex(4096);
        let mut server = BufReader::new(server);
        let mut calls = Vec::new();
        let wire = opted_in(paired);
        let input_bytes = encode_frame(&RaftRpcRequest::AppendEntries(opted_in(paired)))
            .unwrap()
            .len();
        let probe = encode_frame(&RaftRpcRequest::AppendEntries(pending_probe().into())).unwrap();
        peer.write_all(&probe).await.unwrap();
        let seen = std::sync::Mutex::new(&mut calls);
        parallel::serve_wire(&mut server, wire, |rpc| {
            seen.lock()
                .unwrap()
                .push((rpc.entries.len(), rpc.prev_log_id));
            async {
                tokio::task::yield_now().await;
                Ok(Success)
            }
        })
        .await
        .unwrap();
        assert_eq!(calls, [(1, Some(log_id(0))), (0, Some(log_id(1)))]);
        drop(server);
        let mut buf = Vec::new();
        peer.read_to_end(&mut buf).await.unwrap();
        let ack = encode_frame(&RaftRpcResponse::AppendEntries(Ok(Success))).unwrap();
        let old = [ack.as_slice(), ack.as_slice()].concat();
        if paired {
            assert_eq!(
                buf,
                encode_frame(&serde_json::json!({"Paired":[1,1,1]})).unwrap()
            );
            assert!(
                input_bytes + buf.len()
                    < encode_frame(&RaftRpcRequest::AppendEntries(opted_in(false)))
                        .unwrap()
                        .len()
                        + old.len()
            );
        } else {
            assert_eq!(buf, old);
        }
        eprintln!(
            "pair={paired} calls=2 requests=2 request_bytes={} replies={} response_bytes={} total_bytes={}",
            input_bytes + probe.len(),
            if paired { 1 } else { 2 },
            buf.len(),
            input_bytes + probe.len() + buf.len()
        );
    }
}

#[tokio::test]
async fn paired_probe_mismatch_never_publishes_an_early_success() {
    let (server, mut peer) = tokio::io::duplex(4096);
    let mut server = BufReader::new(server);
    write_frame(
        &mut peer,
        &RaftRpcRequest::AppendEntries(heartbeat(2).into()),
    )
    .await
    .unwrap();
    let err = parallel::serve_wire(&mut server, opted_in(true), |_| async {
        Ok(AppendEntriesResponse::Success)
    })
    .await
    .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    drop(server);
    assert_eq!(
        peer.read_u8().await.unwrap_err().kind(),
        io::ErrorKind::UnexpectedEof
    );
}

#[tokio::test]
async fn paired_data_failure_before_probe_replies_without_waiting() {
    let (server, peer) = tokio::io::duplex(4096);
    let mut server = BufReader::new(server);
    let higher = openraft::Vote::new_committed(2, 2);
    tokio::time::timeout(
        Duration::from_secs(1),
        parallel::serve_wire(&mut server, opted_in(true), |_| async {
            Ok(AppendEntriesResponse::HigherVote(higher))
        }),
    )
    .await
    .unwrap()
    .unwrap();
    let response: RaftRpcResponse = read_frame(&mut BufReader::new(peer)).await.unwrap();
    assert!(
        matches!(response, RaftRpcResponse::AppendEntries(Ok(AppendEntriesResponse::HigherVote(v))) if v==higher)
    );
}

#[tokio::test]
async fn fragmented_probe_waits_for_both_results_and_preserves_a_higher_vote() {
    use AppendEntriesResponse::{HigherVote, Success};
    let (server, peer) = tokio::io::duplex(4096);
    let mut server = BufReader::new(server);
    let mut peer = BufReader::new(peer);
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let higher = openraft::Vote::new_committed(2, 2);
    let worker = parallel::serve_wire(&mut server, opted_in(true), |rpc| {
        let tx = tx.clone();
        async move {
            let (done, wait) = oneshot::channel();
            tx.send((rpc.entries.len(), done)).unwrap();
            wait.await.unwrap()
        }
    });
    let remote = async {
        let (n, first) = rx.recv().await.unwrap();
        assert_eq!(n, 1);
        let frame = encode_frame(&RaftRpcRequest::AppendEntries(pending_probe().into())).unwrap();
        peer.write_all(&frame[..3]).await.unwrap();
        tokio::task::yield_now().await;
        peer.write_all(&frame[3..]).await.unwrap();
        let (n, second) = rx.recv().await.unwrap();
        assert_eq!(n, 0);
        second.send(Ok(HigherVote(higher))).unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(10), peer.read_u8())
                .await
                .is_err()
        );
        first.send(Ok(Success)).unwrap();
        for expected in [Success, HigherVote(higher)] {
            let RaftRpcResponse::AppendEntries(Ok(answer)) = read_frame(&mut peer).await.unwrap()
            else {
                panic!("required separate responses on failure")
            };
            assert_eq!(answer, expected);
        }
    };
    tokio::time::timeout(Duration::from_secs(2), async {
        let (result, ()) = tokio::join!(worker, remote);
        result.unwrap();
    })
    .await
    .unwrap();
}
