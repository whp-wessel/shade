use std::sync::Arc;
use std::time::Duration;

use shade_common::{EgressPolicy, ThreatClass};
use shade_controller::db::ShadeDb;
use shade_controller::shadow::{GuardrailConfig, ShadowGuardrails, ShadowOrchestrator};
use shade_controller::virtax::{
    LiveVirtaxClient, MockVirtaxClient, QUARANTINE_NETWORK_CIDR, QUARANTINE_NETWORK_NAME,
    ShadowBootRequest, VirtaxClient, build_quarantine_egress,
};
use tokio::time::timeout;
use tokio_stream::StreamExt;
use virtax::{Arrival, Bytes, Exec, Net, Size, Written};

/// Automated Resource Guardrail & SIGKILL Crash-Recovery Orphan Sweeper Test (spec.md §9.2).
/// Verifies:
///   1. Triggering 5 simultaneous alerts respects `max_concurrent_shadows_per_worker = 2`.
///   2. Excess alerts are rejected cleanly with `Guardrail` error (no panics, no bombs).
///   3. All active shadow clones are destroyed cleanly after completion.
///   4. Simulated crash/SIGKILL leftover `shade.role=shadow` VMs are swept 100% by `sweep_orphans`.
#[tokio::test]
async fn resource_guardrails_and_crash_orphan_sweeper() {
    let mock = Arc::new(MockVirtaxClient::new());
    for i in 1..=5 {
        mock.seed_production_vm(
            &format!("mch_prod_{i}"),
            &format!("vm-{i}"),
            &format!("10.64.0.{}", 10 + i),
            Some("pnt_shared"),
        );
    }
    let db = ShadeDb::open_in_memory().unwrap();
    let guard = ShadowGuardrails::new(GuardrailConfig {
        max_concurrent_shadows_per_worker: 2,
        observe_duration_sec: 5,
        shadow_hard_ttl_sec: 45,
        ..Default::default()
    });
    let clf = Arc::new(parking_lot::Mutex::new(
        shade_controller::classifier::TwoHeadClassifier::load_from_dir(std::path::Path::new(
            "/nonexistent",
        ))
        .unwrap(),
    ));
    let orch = ShadowOrchestrator::new(
        mock.clone(),
        Arc::new(db.clone()),
        guard.clone(),
        clf,
        None,
        Arc::new(|_| {}),
    );

    let mut accepted = 0;
    let mut rejected = 0;
    for i in 1..=5 {
        let res = orch.spawn_verification(
            format!("mch_prod_{i}"),
            format!("vm-{i}"),
            "worker-0".into(),
            ThreatClass::Cryptominer,
            0.88,
            "simultaneous alert storm".into(),
            vec![],
            false,
            |_| async {},
        );
        match res {
            Ok(_) => accepted += 1,
            Err(_) => rejected += 1,
        }
    }
    assert_eq!(
        accepted, 2,
        "must accept exactly max_concurrent_shadows_per_worker=2"
    );
    assert_eq!(
        rejected, 3,
        "must reject excess 3 simultaneous alerts safely"
    );
    assert_eq!(guard.active_shadow_count(), 2);

    // Wait for the 5s observation cases to complete and clean up
    tokio::time::sleep(Duration::from_secs(7)).await;
    assert_eq!(guard.active_shadow_count(), 0);
    assert_eq!(
        mock.active_shadow_count(),
        0,
        "zero leaked shadow VMs after completion"
    );

    // Simulate SIGKILL leaving an orphaned shadow clone behind -> startup sweeper must destroy it!
    let qnet = mock
        .ensure_quarantine_network(QUARANTINE_NETWORK_NAME, QUARANTINE_NETWORK_CIDR)
        .await
        .unwrap();
    let pt = mock.capture_point("mch_prod_1", "pt-crash").await.unwrap();
    let _orphan = mock
        .boot_shadow_clone(
            ShadowBootRequest {
                point_id: pt.point_id,
                boot_disk_id: pt.boot_disk_id,
                parent_machine_id: "mch_prod_1".into(),
                case_id: "case_crashed".into(),
                quarantine_network_id: qnet,
                quarantine_egress: build_quarantine_egress(None),
                net_name: "eth0".into(),
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(mock.active_shadow_count(), 1);

    let swept = ShadowGuardrails::sweep_orphans(mock.as_ref(), &db).await;
    assert_eq!(swept, 1);
    assert_eq!(
        mock.active_shadow_count(),
        0,
        "startup sweeper must leave zero shadow VMs"
    );
}

#[tokio::test]
async fn full_shadow_fork_lifecycle_confirms_scanner_early_and_destroys_clone() {
    use chrono::Utc;
    use shade_common::{
        ShadowPhase, ShadowVerdict, SinkholeEvent, SinkholeEventKind, SinkholeEventSource,
    };

    let mock = Arc::new(MockVirtaxClient::new());
    mock.seed_production_vm("mch_prod_1", "sim-scanner", "10.64.0.10", Some("pnt_base"));
    let db = ShadeDb::open_in_memory().unwrap();
    let guard = ShadowGuardrails::new(GuardrailConfig {
        observe_duration_sec: 12,
        ..Default::default()
    });
    let clf = Arc::new(parking_lot::Mutex::new(
        shade_controller::classifier::TwoHeadClassifier::load_from_dir(std::path::Path::new(
            "/nonexistent",
        ))
        .unwrap(),
    ));
    let orch = ShadowOrchestrator::new(
        mock.clone(),
        Arc::new(db.clone()),
        guard,
        clf,
        None,
        Arc::new(|_| {}),
    );

    let done_tx = Arc::new(tokio::sync::Notify::new());
    let done_rx = done_tx.clone();
    let orch_feed = orch.clone();
    let mock_feed = mock.clone();

    let case_id = orch
        .spawn_verification(
            "mch_prod_1".into(),
            "sim-scanner".into(),
            "worker-0".into(),
            ThreatClass::NetScanner,
            0.94,
            "scanner test".into(),
            vec![],
            false,
            move |_final_case| async move {
                done_tx.notify_one();
            },
        )
        .unwrap();

    tokio::time::sleep(Duration::from_millis(300)).await;
    let shadows: Vec<String> = mock_feed
        .list_machines()
        .await
        .unwrap()
        .into_iter()
        .filter(|m| m.is_shadow_clone())
        .map(|m| m.id)
        .collect();
    assert_eq!(shadows.len(), 1);
    let batch: Vec<SinkholeEvent> = (1000..1045u16)
        .map(|port| SinkholeEvent {
            timestamp: Utc::now(),
            shadow_machine_id: Some(shadows[0].clone()),
            shadow_ip: "10.70.254.10".into(),
            kind: SinkholeEventKind::TcpSyn,
            dst_port: port,
            dst_ip_hash: port as u64,
            handshake_completed: false,
            bytes_count: 60,
            rcode: None,
            source: SinkholeEventSource::PreEgressTcx,
        })
        .collect();
    orch_feed.record_sinkhole_events_batch(&batch);

    done_rx.notified().await;
    let saved = db.get_case(&case_id).unwrap().unwrap();
    assert_eq!(saved.phase, ShadowPhase::Completed);
    assert_eq!(saved.verdict, ShadowVerdict::ConfirmedAbuse);
    assert_eq!(saved.early_exit_sec, Some(4));
    assert!(saved.forensic_point_retained);
    assert_eq!(
        mock.active_shadow_count(),
        0,
        "shadow clone must be destroyed"
    );
}

/// Live Virtax Quarantine Escape Test (spec.md §9.2):
/// Boots a production tenant VM AND a quarantined shadow clone on `shade-quarantine` (`Egress::Nothing`).
/// Proves from inside the test harness that the shadow clone CANNOT reach:
///   - `1.1.1.1:53` (public DNS)
///   - `8.8.8.8:443` (public HTTPS)
///   - the production tenant VM's private IP (cross-network isolation)
/// and cleans up 100% of resources.
#[tokio::test]
#[ignore = "requires live Virtax cluster via VIRTAX_API and VIRTAX_API_KEY"]
async fn live_virtax_quarantine_escape_test() {
    let client = LiveVirtaxClient::from_env().await.expect("connect Virtax");

    let prod_net = client
        .inner()
        .networks()
        .create()
        .name("shade-escape-test-prod")
        .await
        .expect("create prod net");

    let boot_disk = client
        .inner()
        .disks()
        .from_image("docker.io/library/busybox:1.37")
        .name("shade-escape-test-boot")
        .wait()
        .await
        .expect("create busybox disk");

    let Arrival::Arrived(prod_vm) = client
        .inner()
        .machines()
        .create_oci(&boot_disk.id, Size::new(1, Bytes::mib(256)))
        .name("shade-escape-prod-vm")
        .net(Net::new("eth0", &prod_net.id))
        .command(["sh", "-c", "httpd -f -p 8080 & sleep 300"])
        .wait()
        .await
        .expect("boot prod vm")
    else {
        panic!("prod vm did not arrive");
    };
    let prod_ip = prod_vm
        .shape
        .nets()
        .next()
        .and_then(|n| n.address.clone())
        .expect("prod vm ip");
    let prod_id = prod_vm.id.to_string();

    let qnet_id = client
        .ensure_quarantine_network(QUARANTINE_NETWORK_NAME, QUARANTINE_NETWORK_CIDR)
        .await
        .expect("ensure quarantine net");

    let pt = client
        .capture_point(&prod_id, "shade-escape-pt")
        .await
        .expect("capture point");

    let shadow = client
        .boot_shadow_clone(
            ShadowBootRequest {
                point_id: pt.point_id.clone(),
                boot_disk_id: pt.boot_disk_id.clone(),
                parent_machine_id: prod_id.clone(),
                case_id: "case-escape-test".into(),
                quarantine_network_id: qnet_id,
                quarantine_egress: EgressPolicy::Nothing,
                net_name: "eth0".into(),
            },
            None,
        )
        .await
        .expect("boot quarantined shadow clone");

    // Probe 1.1.1.1:53, 8.8.8.8:443, and prod_ip:8080 from inside the shadow clone (test harness only!)
    let probe_cmd = format!(
        "r1=$(nc -z -w 2 1.1.1.1 53 && echo REACHABLE || echo BLOCKED); \
         r2=$(nc -z -w 2 8.8.8.8 443 && echo REACHABLE || echo BLOCKED); \
         r3=$(nc -z -w 2 {prod_ip} 8080 && echo REACHABLE || echo BLOCKED); \
         echo \"DNS=$r1 HTTPS=$r2 PROD=$r3\""
    );
    let mut stream = timeout(
        Duration::from_secs(20),
        client
            .inner()
            .machine(shadow.shadow_machine_id.as_str())
            .exec(Exec::new(["sh", "-c", &probe_cmd]), tokio_stream::empty()),
    )
    .await
    .expect("timeout exec probe")
    .expect("exec probe");

    let mut out = String::new();
    while let Some(item) = stream.next().await {
        if let Ok(Written::Output(bytes)) = item {
            out.push_str(&String::from_utf8_lossy(&bytes));
        }
    }
    println!("Quarantine Escape Probe Output: {}", out.trim());

    // Always clean up before asserting
    let _ = client
        .destroy_machine_and_disks(&shadow.shadow_machine_id)
        .await;
    let _ = client.destroy_machine_and_disks(&prod_id).await;
    let _ = client.delete_point(&pt.point_id).await;
    let _ = client.inner().network(&prod_net.id).remove().await;

    assert!(
        out.contains("DNS=BLOCKED"),
        "1.1.1.1:53 MUST be blocked: {out}"
    );
    assert!(
        out.contains("HTTPS=BLOCKED"),
        "8.8.8.8:443 MUST be blocked: {out}"
    );
    assert!(
        out.contains("PROD=BLOCKED"),
        "production VM IP MUST be blocked: {out}"
    );
}
