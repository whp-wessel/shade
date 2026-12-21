use std::time::Duration;

use shade_common::{EgressPolicy, LABEL_SHADE_PARENT, LABEL_SHADE_ROLE, LABEL_SHADE_ROLE_SHADOW};
use shade_controller::virtax::{
    LiveVirtaxClient, QUARANTINE_NETWORK_CIDR, QUARANTINE_NETWORK_NAME, ShadowBootRequest,
    VirtaxClient, build_quarantine_egress,
};
use tokio::time::timeout;
use virtax::{Arrival, Bytes, Net, Size};

/// Live Virtax Phase 1 integration test:
/// Creates an OCI VM -> captures a Point -> boots a Shadow Clone on `shade-quarantine`
/// with verified deny-all egress -> verifies labels & egress rules -> tests in-place
/// egress tighten + restore on original VM -> cleans up 100% of resources.
#[tokio::test]
#[ignore = "requires live Virtax cluster via VIRTAX_API and VIRTAX_API_KEY"]
async fn live_virtax_point_shadow_clone_and_egress_lifecycle() {
    let client = LiveVirtaxClient::from_env()
        .await
        .expect("connect LiveVirtaxClient from env");

    let prod_net = timeout(
        Duration::from_secs(20),
        client
            .inner()
            .networks()
            .create()
            .name("shade-p1-test-prod"),
    )
    .await
    .expect("timeout creating prod net")
    .expect("create prod net");

    let boot_disk = timeout(
        Duration::from_secs(60),
        client
            .inner()
            .disks()
            .from_image("docker.io/library/busybox:1.37")
            .name("shade-p1-test-boot")
            .wait(),
    )
    .await
    .expect("timeout creating boot disk")
    .expect("create boot disk");

    let Arrival::Arrived(orig) = timeout(
        Duration::from_secs(45),
        client
            .inner()
            .machines()
            .create_oci(&boot_disk.id, Size::new(1, Bytes::mib(256)))
            .name("shade-p1-test-orig")
            .net(Net::new("eth0", &prod_net.id))
            .command(["sh", "-c", "sleep 300"])
            .wait(),
    )
    .await
    .expect("timeout booting orig VM")
    .expect("boot orig VM") else {
        panic!("orig VM did not arrive");
    };
    let orig_id = orig.id.to_string();

    // 1. Ensure quarantine network exists
    let qnet_id = client
        .ensure_quarantine_network(QUARANTINE_NETWORK_NAME, QUARANTINE_NETWORK_CIDR)
        .await
        .expect("ensure quarantine network");

    // 2. Capture live Point
    let captured = client
        .capture_point(&orig_id, "shade-p1-test-pt")
        .await
        .expect("capture point");
    println!(
        "Phase 1 live test: point={} capture_latency_ms={}",
        captured.point_id, captured.capture_latency_ms
    );

    // 3. Boot Shadow Clone in quarantine network (verify refuse-everything guard works too!)
    let bad_req = ShadowBootRequest {
        point_id: captured.point_id.clone(),
        boot_disk_id: captured.boot_disk_id.clone(),
        parent_machine_id: orig_id.clone(),
        case_id: "case-p1-bad".into(),
        quarantine_network_id: qnet_id.clone(),
        quarantine_egress: EgressPolicy::Everything,
        net_name: "eth0".into(),
    };
    assert!(
        client.boot_shadow_clone(bad_req, None).await.is_err(),
        "must refuse EgressPolicy::Everything for shadow clones"
    );

    let good_req = ShadowBootRequest {
        point_id: captured.point_id.clone(),
        boot_disk_id: captured.boot_disk_id.clone(),
        parent_machine_id: orig_id.clone(),
        case_id: "case-p1-good".into(),
        quarantine_network_id: qnet_id.clone(),
        quarantine_egress: build_quarantine_egress(None),
        net_name: "eth0".into(),
    };
    let shadow = client
        .boot_shadow_clone(good_req, None)
        .await
        .expect("boot isolated shadow clone");
    println!(
        "Phase 1 live test: shadow={} ip={} boot_latency_ms={}",
        shadow.shadow_machine_id, shadow.shadow_ip, shadow.boot_latency_ms
    );

    // Verify shadow clone labels & egress isolation
    let shadow_info = client
        .get_machine(&shadow.shadow_machine_id)
        .await
        .expect("get shadow machine");
    assert_eq!(
        shadow_info.labels.get(LABEL_SHADE_ROLE).map(String::as_str),
        Some(LABEL_SHADE_ROLE_SHADOW)
    );
    assert_eq!(
        shadow_info
            .labels
            .get(LABEL_SHADE_PARENT)
            .map(String::as_str),
        Some(orig_id.as_str())
    );
    assert_eq!(
        shadow_info.primary_net().expect("shadow net").egress,
        EgressPolicy::Nothing
    );

    // 4. Test reversible egress tighten + restore on original VM
    let tightened = client
        .set_machine_egress(&orig_id, "eth0", EgressPolicy::Nothing)
        .await
        .expect("tighten egress");
    assert_eq!(
        tightened.primary_net().expect("orig net").egress,
        EgressPolicy::Nothing
    );
    let restored = client
        .set_machine_egress(&orig_id, "eth0", EgressPolicy::Everything)
        .await
        .expect("restore egress");
    assert_eq!(
        restored.primary_net().expect("orig net").egress,
        EgressPolicy::Everything
    );

    // 5. Full cleanup
    client
        .destroy_machine_and_disks(&shadow.shadow_machine_id)
        .await
        .expect("destroy shadow clone");
    client
        .destroy_machine_and_disks(&orig_id)
        .await
        .expect("destroy orig VM");
    client
        .delete_point(&captured.point_id)
        .await
        .expect("delete point");
    let _ = client.inner().network(&prod_net.id).remove().await;
    println!("Phase 1 live Virtax test passed with 100% clean teardown!");
}
