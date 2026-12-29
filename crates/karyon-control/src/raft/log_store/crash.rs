//! Interrupt the real writer, including its background spare. Only a child
//! running this one fixture arms the hook. No process-wide env mutation.
use super::tests::{blank, open, staged};
use super::*;
use openraft::storage::RaftLogStorageExt;
use std::os::unix::process::ExitStatusExt;
use std::process::Command;
use std::sync::OnceLock;

static STOP: OnceLock<String> = OnceLock::new();
const CHILD: &str = "KARYON_TEST_WAL_CRASH_CHILD";
const TEST: &str = "raft::log_store::crash::interrupted_publication";

pub(super) fn at(point: &str) {
    if STOP.get().is_some_and(|p| p == point) {
        // SAFETY: SIGKILL has no handler and targets only this child process.
        unsafe { libc::raise(libc::SIGKILL) };
        panic!("could not stop writer");
    }
}

fn entry(op: &str, i: u64) -> Entry<KaryonRaftTypeConfig> {
    use crate::raft::{RaftBatchRequest, TimestampedCommand};
    use karyon_schema::{BudgetPoolId, BudgetPoolSpec, Namespace};
    let mut e = blank(i);
    if op == "rotate" && i == 1 {
        e.payload = openraft::EntryPayload::Normal(RaftBatchRequest {
            commands: vec![TimestampedCommand {
                timestamp_ms: 0,
                command: crate::ControlCommand::CreateBudgetPool {
                    spec: BudgetPoolSpec {
                        pool_id: BudgetPoolId::new("rotate"),
                        namespace: Namespace::new("wal"),
                        max_cost_micro_usd: 1,
                        pricing_version: "x".repeat(SEGMENT_BYTES as usize),
                    },
                },
            }],
        });
    }
    e
}

async fn write_until_interrupted(op: &str, point: &str) {
    let dir = Path::new("wal");
    fs::create_dir(dir).unwrap();
    let mut store = open(dir, 2).unwrap();
    store.save_vote(&Vote::new_committed(7, 1)).await.unwrap();
    store
        .blocking_append([blank(0), entry(op, 1)])
        .await
        .unwrap();
    if op == "rotate" {
        let mut inner = store.inner.lock().unwrap();
        let spare = inner
            .spare
            .take()
            .unwrap()
            .rx
            .recv_timeout(std::time::Duration::from_secs(15))
            .unwrap()
            .unwrap();
        inner.spare = Some(staged(spare));
    }
    STOP.set(point.to_owned()).unwrap();
    match op {
        "vote" => store.save_vote(&Vote::new_committed(8, 2)).await.unwrap(),
        "rotate" | "append" => store.blocking_append([blank(2)]).await.unwrap(),
        _ => panic!("unknown operation"),
    }
    at("returned");
    panic!("missed {op} {point}");
}

async fn check(dir: &Path, op: &str, point: &str, raw: bool) {
    let meta = PersistedLogMeta::load(&dir.join("raft-meta.json"))
        .unwrap()
        .unwrap();
    let published = matches!(point, "durable" | "returned") || (!raw && point == "renamed");
    let new_vote = meta.vote == Some(Vote::new_committed(8, 2));
    let rotated = !meta.segments.unwrap().sealed.is_empty();
    if op != "vote" || point != "renamed" || !raw {
        assert_eq!(new_vote, op == "vote" && published);
    }
    if op != "rotate" || point != "renamed" || !raw {
        assert_eq!(rotated, op == "rotate" && published);
    }
    let unrelated = dir.join("raft-meta.operator.tmp");
    fs::write(&unrelated, b"keep").unwrap();
    let mut store = open(dir, 2).unwrap();
    assert_eq!(fs::read(&unrelated).unwrap(), b"keep");
    for item in fs::read_dir(dir).unwrap() {
        let path = item.unwrap().path();
        assert!(
            path == unrelated || path.extension().is_none_or(|e| e != "tmp"),
            "abandoned metadata survived restart: {}",
            path.display()
        );
    }
    // A committed self vote is fenced at restart, even if it was visible
    // only because the directory rename survived the cut.
    let vote = if new_vote {
        Vote::new(9, 0)
    } else {
        Vote::new_committed(7, 1)
    };
    assert_eq!(store.read_vote().await.unwrap(), Some(vote));
    let entries = store.try_get_log_entries(..).await.unwrap();
    if raw && op == "append" && point == "written" {
        assert!(matches!(entries.len(), 2 | 3));
    } else {
        let appended = op == "append" || (op == "rotate" && point == "returned");
        assert_eq!(entries.len(), if appended { 3 } else { 2 });
    }
    assert!(
        entries
            == (0..entries.len() as u64)
                .map(|i| entry(op, i))
                .collect::<Vec<_>>()
    );
    let next = entries.len() as u64;
    store.blocking_append([blank(next)]).await.unwrap();
    drop(store);
    let mut restarted = open(dir, 2).unwrap();
    assert_eq!(restarted.read_vote().await.unwrap(), Some(vote));
    assert!(
        restarted.try_get_log_entries(..).await.unwrap()
            == (0..=next).map(|i| entry(op, i)).collect::<Vec<_>>()
    );
}

async fn run(raw: bool) {
    for (op, points) in [
        (
            "rotate",
            &["prepared", "renamed", "durable", "returned"][..],
        ),
        ("vote", &["prepared", "renamed", "durable", "returned"][..]),
        ("append", &["written", "flushed", "returned"][..]),
    ] {
        for point in points {
            let root = tempfile::tempdir().unwrap();
            let exe = std::env::current_exe().unwrap();
            let mut child = if raw {
                let mut ns = Command::new("unshare");
                ns.args([
                    "--mount",
                    "--propagation",
                    "private",
                    "bash",
                    "-euc",
                    include_str!("crash-image.sh"),
                    "wal-image",
                ])
                .arg(exe);
                ns
            } else {
                Command::new(exe)
            };
            let status = child
                .current_dir(root.path())
                .env(CHILD, format!("{op}:{point}"))
                .args(["--exact", TEST])
                .status()
                .unwrap();
            if raw {
                assert!(status.success(), "block image at {op} {point}: {status}");
            } else {
                assert_eq!(status.signal(), Some(libc::SIGKILL), "{op} {point}");
            }
            check(&root.path().join("wal"), op, point, raw).await;
            eprintln!("WAL recovery verified raw={raw} op={op} cut={point}");
        }
    }
}

#[tokio::test]
async fn interrupted_publication() {
    if let Ok(arm) = std::env::var(CHILD) {
        let (op, point) = arm.split_once(':').unwrap();
        write_until_interrupted(op, point).await;
    } else {
        run(false).await;
    }
}

#[tokio::test]
#[ignore = "requires Linux root, private mounts, ext4, loop devices and e2fsprogs"]
async fn raw_ext4_after_interrupted_publication() {
    run(true).await;
}
