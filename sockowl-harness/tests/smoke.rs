//! Starts every node of the topology and reaches each daemon socket.
//! Needs root: run with `sockowl-harness/run.sh`.

use sockowl_harness::Harness;

fn smoke(controllers: u8, nodes: usize) {
    let mut h = Harness::demo(controllers).unwrap();
    assert_eq!(h.roles().len(), nodes);
    h.start_all().unwrap();
    for r in h.roles() {
        let hello = h.reach(r).unwrap();
        assert!(
            hello.get("Hello").is_some(),
            "{}: first line {hello}",
            r.name()
        );
    }
}

#[test]
#[ignore = "needs root and sockowl-demo; run sockowl-harness/run.sh"]
fn seven_nodes() {
    smoke(2, 7);
}

#[test]
#[ignore = "needs root and sockowl-demo; run sockowl-harness/run.sh"]
fn eight_nodes_three_controllers() {
    smoke(3, 8);
}
