//! Exercise the public production HTTP router and the actual server executable.
use karyon_control::{MtlsClusterBundle, SnapshotUploadResponse, write_secret_file_0600};
use sha2::{Digest, Sha256};
use std::fs;
use std::net::{SocketAddr, TcpListener};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

struct Servers(Vec<Child>);

impl Drop for Servers {
    fn drop(&mut self) {
        for child in &mut self.0 {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn logs(directory: &std::path::Path) -> String {
    (0..3)
        .map(|i| fs::read_to_string(directory.join(format!("server-{i}.log"))).unwrap_or_default())
        .collect::<Vec<_>>()
        .join("\n")
}

fn boot_servers(root: &Path) -> (Servers, Vec<SocketAddr>, reqwest::Client) {
    let tls = root.join("tls");
    MtlsClusterBundle::load_or_create_in_dir(&tls).expect("test cluster CA");
    let signer = karyon_broker::CapsuleTokenSigner::generate();
    write_secret_file_0600(
        &tls.join("capsule-token.ed25519.key"),
        &signer.secret_bytes(),
    )
    .expect("signer");
    fs::write(tls.join("capsule-token.ed25519.pub"), signer.public_bytes()).expect("public key");

    let reservations: Vec<_> = (0..9)
        .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
        .collect();
    let addresses: Vec<_> = reservations
        .iter()
        .map(|r| r.local_addr().unwrap())
        .collect();
    let peers = (0..3)
        .map(|i| format!("{}={}", i + 1, addresses[i * 3 + 2]))
        .collect::<Vec<_>>()
        .join(",");
    drop(reservations);
    let mut servers = Servers(Vec::new());
    for i in 0..3 {
        let disk = root.join(format!("server-{i}"));
        fs::create_dir(&disk).unwrap();
        let role_tls = disk.join("tls");
        karyon_control::ensure_secret_dir_0700(&role_tls).unwrap();
        for entry in fs::read_dir(&tls).unwrap() {
            let entry = entry.unwrap();
            fs::copy(entry.path(), role_tls.join(entry.file_name())).unwrap();
        }
        let log = fs::File::create(root.join(format!("server-{i}.log"))).unwrap();
        servers.0.push(
            Command::new(env!("CARGO_BIN_EXE_karyon"))
                .args([
                    "server",
                    "--raft-id",
                    &(i + 1).to_string(),
                    "--peers",
                    &peers,
                    "--http-listen",
                    &addresses[i * 3].to_string(),
                    "--tunnel-listen",
                    &addresses[i * 3 + 1].to_string(),
                    "--raft-listen",
                    &addresses[i * 3 + 2].to_string(),
                    "--api-key",
                    "artifact-test-admin",
                ])
                .arg("--tls-dir")
                .arg(&role_tls)
                .arg("--state-dir")
                .arg(&disk)
                .env("TOKIO_WORKER_THREADS", "2")
                .stdout(log.try_clone().unwrap())
                .stderr(Stdio::from(log))
                .spawn()
                .expect("server process"),
        );
    }
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(15))
        .build()
        .unwrap();
    (servers, addresses, client)
}

fn workspace_archive(payload: &[u8]) -> Vec<u8> {
    let gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    let mut tar = tar::Builder::new(gzip);
    let mut header = tar::Header::new_gnu();
    header.set_size(payload.len() as u64);
    header.set_cksum();
    tar.append_data(&mut header, "note", payload).unwrap();
    tar.into_inner().unwrap().finish().unwrap()
}

async fn upload(
    root: &Path,
    client: &reqwest::Client,
    ingress: SocketAddr,
    archive: &[u8],
) -> SnapshotUploadResponse {
    let upload_url = format!("http://{ingress}/v1/snapshots/upload");
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            if let Ok(response) = client
                .post(&upload_url)
                .bearer_auth("artifact-test-admin")
                .header("x-karyon-namespace", "owner")
                .body(archive.to_vec())
                .send()
                .await
                && response.status().is_success()
            {
                break response.json().await.unwrap();
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("upload never acknowledged by cluster:\n{}", logs(root)))
}

fn destroy_receiving_disk(servers: &mut Servers, root: &Path) {
    servers.0[0].kill().unwrap();
    servers.0[0].wait().unwrap();
    fs::remove_dir_all(root.join("server-0")).expect("destroy test server's entire data disk");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn acknowledged_snapshot_survives_the_loss_of_the_receiving_server_disk() {
    let temp = tempfile::tempdir().expect("temporary cluster disks");
    let (mut servers, addresses, client) = boot_servers(temp.path());
    let archive = workspace_archive(b"archived workspace");
    let expected = hex::encode(Sha256::digest(&archive));
    let uploaded = upload(temp.path(), &client, addresses[0], &archive).await;
    assert_eq!(uploaded.sha256, expected);
    let survivors: Vec<_> = (1..3)
        .filter(|i| {
            temp.path()
                .join(format!("server-{i}/cas/blobs/{expected}"))
                .is_file()
        })
        .collect();
    assert!(
        !survivors.is_empty(),
        "the upload must be durable on at least two disks"
    );
    destroy_receiving_disk(&mut servers, temp.path());
    // Prefer the server which must fetch from a surviving replica.
    let reader = (1..3).find(|id| !survivors.contains(id)).unwrap_or(1);
    let url = format!(
        "http://{}/v1/snapshots/{}",
        addresses[reader * 3],
        uploaded.snapshot_id
    );
    let recovered = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            if let Ok(reply) = client
                .get(&url)
                .bearer_auth("artifact-test-admin")
                .header("x-karyon-namespace", "owner")
                .send()
                .await
                && reply.status().is_success()
            {
                assert_eq!(
                    reply.headers()["x-karyon-sha256"].to_str().unwrap(),
                    expected
                );
                break reply.bytes().await.unwrap();
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "could not recover from a surviving server:\n{}",
            logs(temp.path())
        )
    });
    assert_eq!(recovered.as_ref(), archive.as_slice());
    let forbidden = client
        .get(&url)
        .bearer_auth("artifact-test-admin")
        .header("x-karyon-namespace", "unrelated")
        .send()
        .await
        .unwrap();
    assert_eq!(forbidden.status(), reqwest::StatusCode::NOT_FOUND);
}

async fn wait_for_surviving_disks(root: &Path, digest: &str) {
    let paths = [1, 2].map(|i| root.join(format!("server-{i}/cas/blobs/{digest}")));
    tokio::time::timeout(Duration::from_secs(15), async {
        while !paths.iter().all(|path| path.is_file()) {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        for path in paths {
            assert_eq!(hex::encode(Sha256::digest(fs::read(path).unwrap())), digest);
        }
    })
    .await
    .unwrap_or_else(|_| panic!("CAS disks did not recover:\n{}", logs(root)));
}

async fn verify_archive_download(mut reply: reqwest::Response, expected: &[u8], digest: &str) {
    assert_eq!(reply.status(), reqwest::StatusCode::OK);
    assert_eq!(reply.headers()["x-karyon-sha256"].to_str().unwrap(), digest);
    assert_eq!(reply.content_length(), Some(expected.len() as u64));
    let mut hash = Sha256::new();
    let mut offset = 0;
    while let Some(chunk) = reply.chunk().await.unwrap() {
        let end = offset + chunk.len();
        assert!(
            expected.get(offset..end) == Some(chunk.as_ref()),
            "archive differs at byte {offset}"
        );
        offset = end;
        hash.update(chunk);
    }
    assert_eq!(offset, expected.len());
    assert_eq!(hex::encode(hash.finalize()), digest);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn real_servers_auto_repair_cas_redundancy_and_export_cutpoint_artifacts() {
    use karyon_control::recovery::BackupCutpointManifest;
    use ring::rand::{SecureRandom, SystemRandom};

    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let (mut servers, addresses, client) = boot_servers(root);
    let mut payload = vec![0; 4 * 1024 * 1024];
    SystemRandom::new().fill(&mut payload).unwrap();
    let archive = workspace_archive(&payload);
    let expected = hex::encode(Sha256::digest(&archive));
    let snapshot = upload(root, &client, addresses[0], &archive).await;
    assert_eq!(snapshot.sha256, expected);
    let disk = |i| root.join(format!("server-{i}/cas/blobs/{expected}"));
    assert!(
        disk(0).is_file(),
        "receiving server must have a durable copy"
    );
    let original_replica = (1..3)
        .find(|i| disk(*i).is_file())
        .expect("second durable copy");
    destroy_receiving_disk(&mut servers, root);
    // Filesystem observation only. No read-through request can populate the third disk.
    wait_for_surviving_disks(root, &expected).await;

    fs::remove_file(disk(original_replica)).expect("lose a live replica");
    let base = format!("http://{}", addresses[original_replica * 3]);
    let get = |path: &str| {
        client
            .get(format!("{base}{path}"))
            .bearer_auth("artifact-test-admin")
            .header("x-karyon-namespace", "owner")
    };
    let reply = get(&format!("/v1/snapshots/{}", snapshot.snapshot_id))
        .send()
        .await
        .unwrap();
    verify_archive_download(reply, &archive, &expected).await;
    wait_for_surviving_disks(root, &expected).await;

    let manifest: BackupCutpointManifest = client
        .post(format!("{base}/v1/cluster/backup-cutpoint"))
        .bearer_auth("artifact-test-admin")
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(manifest.referenced_cas_digests.contains(&expected));
    let path = format!(
        "/v1/cluster/backup-cutpoints/{}/artifacts/{expected}",
        manifest.cutpoint_id
    );
    verify_archive_download(get(&path).send().await.unwrap(), &archive, &expected).await;
}
