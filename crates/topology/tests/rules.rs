//! One test for each rule of the validation, and for the translator, the diff and the file reader.

mod support;
use ct_topology::compile::*;
use ct_topology::diff::*;
use ct_topology::file::*;
use ct_topology::model::*;
use ct_topology::validate::*;
use support::*;

fn find(f: &[Finding], code: Code) -> Vec<&Finding> {
    f.iter().filter(|x| x.code == code).collect()
}

/// The rule fires, as an error, and names the element.
fn fires(t: &Topology, code: Code, element: &str) {
    let f = validate(t);
    let hits = find(&f, code);
    assert!(!hits.is_empty(), "{code:?} did not fire: {f:?}");
    assert!(hits.iter().any(|h| h.element == element && h.severity == Severity::Error), "{code:?} names {:?}, wanted {element}", hits);
    assert!(!is_valid(&f));
    assert!(matches!(compile(t, &Instances::new()), Err(CompileError::Invalid(_))), "compile must refuse a topology with {code:?}");
}

#[test]
fn the_sample_is_valid() {
    let f = validate(&sample());
    assert!(is_valid(&f), "{f:?}");
}

#[test]
fn too_many_nodes() {
    let mut t = sample();
    for i in 0..limits::MAX_NODES {
        t.nodes.insert(n(&format!("z{i}")), single());
    }
    fires(&t, Code::TooManyNodes, "topology");
}

#[test]
fn too_many_connections() {
    let mut t = sample();
    for i in 0..=limits::MAX_CONNECTIONS {
        t.connections.insert(n(&format!("z{i}")), pair("api", "db", &[]));
    }
    fires(&t, Code::TooManyConnections, "topology");
}

#[test]
fn too_many_labels_services_uses() {
    let mut t = sample();
    for i in 0..=limits::MAX_LABELS {
        t.nodes.get_mut(&n("db")).unwrap().labels.insert(n(&format!("l{i}")));
    }
    fires(&t, Code::TooManyLabels, "node db");
    let mut t = sample();
    for i in 0..=limits::MAX_SERVICES {
        t.nodes.get_mut(&n("db")).unwrap().services.insert(n(&format!("s{i}")), Target::new("h", 1).unwrap());
    }
    fires(&t, Code::TooManyServices, "node db");
    let mut t = sample();
    for i in 0..=limits::MAX_USES {
        t.connections.get_mut(&n("api-db")).unwrap().uses.insert(n(&format!("u{i}")));
    }
    fires(&t, Code::TooManyUses, "connection api-db");
}

#[test]
fn many_max_out_of_range() {
    for max in [0u16, limits::MAX_INSTANCES + 1] {
        let mut t = sample();
        t.nodes.get_mut(&n("api")).unwrap().kind = Kind::Many { max };
        fires(&t, Code::ManyMaxOutOfRange, "node api");
    }
}

#[test]
fn guest_many() {
    let mut t = sample();
    let p = t.nodes.get_mut(&n("partner")).unwrap();
    p.kind = Kind::Many { max: 2 };
    fires(&t, Code::GuestMany, "node partner");
}

#[test]
fn unknown_node() {
    let mut t = sample();
    t.connections.insert(n("bad"), pair("api", "ghost", &[]));
    fires(&t, Code::UnknownNode, "connection bad");
}

#[test]
fn pair_with_self_and_duplicate_pair() {
    let mut t = sample();
    t.connections.insert(n("loop"), pair("db", "db", &[]));
    fires(&t, Code::PairWithSelf, "connection loop");
    let mut t = sample();
    t.connections.insert(n("api-db-2"), pair("api", "db", &[]));
    fires(&t, Code::DuplicatePair, "connection api-db-2");
    // The other direction is its own connection and is allowed.
    let mut t = sample();
    t.connections.insert(n("db-partner"), pair("db", "partner", &[]));
    assert!(is_valid(&validate(&t)));
}

#[test]
fn many_to_many() {
    let mut t = sample();
    let mut other = single();
    other.kind = Kind::Many { max: 2 };
    t.nodes.insert(n("workers"), other);
    t.connections.insert(n("m2m"), pair("api", "workers", &[]));
    fires(&t, Code::ManyToMany, "connection m2m");
}

#[test]
fn star_rules() {
    let hubbed = || {
        topo(
            vec![("hub", with_service(single(), "web", "localhost", 80)), ("a", single()), ("b", single())],
            vec![("bus", star("hub", &["a", "b"], &["web"]))],
        )
    };
    assert!(is_valid(&validate(&hubbed())));

    let mut t = hubbed();
    t.nodes.get_mut(&n("hub")).unwrap().kind = Kind::Many { max: 2 };
    fires(&t, Code::HubNotSingle, "connection bus");

    let mut t = hubbed();
    t.connections.insert(n("bus"), star("hub", &[], &[]));
    fires(&t, Code::StarWithoutSpokes, "connection bus");

    let mut t = hubbed();
    for i in 0..=limits::MAX_SPOKES {
        t.nodes.insert(n(&format!("s{i}")), single());
        if let Shape::Star { spokes, .. } = &mut t.connections.get_mut(&n("bus")).unwrap().shape {
            spokes.insert(n(&format!("s{i}")));
        }
    }
    fires(&t, Code::StarTooLarge, "connection bus");

    let mut t = hubbed();
    t.connections.insert(n("bus"), star("hub", &["a", "hub"], &[]));
    fires(&t, Code::HubAmongSpokes, "connection bus");
}

#[test]
fn a_guest_never_joins_a_star() {
    for guest in ["a", "hub"] {
        let mut t = topo(vec![("hub", single()), ("a", single()), ("b", single())], vec![("bus", star("hub", &["a", "b"], &[]))]);
        t.nodes.get_mut(&n(guest)).unwrap().guest = true;
        fires(&t, Code::GuestInStar, "connection bus");
    }
}

#[test]
fn unknown_service() {
    let mut t = sample();
    t.connections.get_mut(&n("api-db")).unwrap().uses.insert(n("mysql"));
    fires(&t, Code::UnknownService, "connection api-db");
}

#[test]
fn too_many_connections_on_one_node() {
    let mut t = sample();
    for i in 0..=limits::MAX_PER_NODE {
        t.nodes.insert(n(&format!("p{i}")), single());
        t.connections.insert(n(&format!("c{i}")), pair(&format!("p{i}"), "db", &[]));
    }
    fires(&t, Code::TooManyConnectionsOnNode, "node db");
}

#[test]
fn hint_chain() {
    // a -> b -> c: nothing connects a to c.
    let t = topo(vec![("a", single()), ("b", single()), ("c", single())], vec![("ab", pair("a", "b", &[])), ("bc", pair("b", "c", &[]))]);
    let f = validate(&t);
    assert!(is_valid(&f));
    let chain = find(&f, Code::Chain);
    assert_eq!(chain.len(), 1, "{f:?}");
    assert_eq!(chain[0].element, "node b");
    assert_eq!(chain[0].severity, Severity::Warning);
    assert!(chain[0].message.contains("a and c"));
    // Closing the triangle removes the hint.
    let mut t = t;
    t.connections.insert(n("ac"), pair("a", "c", &[]));
    assert!(find(&validate(&t), Code::Chain).is_empty());
}

#[test]
fn spokes_of_one_star_are_not_a_chain_but_a_pair_next_to_a_star_is() {
    let t = topo(vec![("hub", single()), ("a", single()), ("b", single())], vec![("bus", star("hub", &["a", "b"], &[]))]);
    assert!(find(&validate(&t), Code::Chain).is_empty());
    let mut t = t;
    t.nodes.insert(n("x"), single());
    t.connections.insert(n("hx"), pair("hub", "x", &[]));
    let chain = find(&validate(&t), Code::Chain).len();
    assert_eq!(chain, 2, "x does not connect to a and not to b; a and b are one star");
}

#[test]
fn hint_single_point_of_failure_and_unconnected() {
    let t = topo(
        vec![("a", single()), ("b", single()), ("c", single()), ("lonely", single())],
        vec![("ab", pair("a", "b", &[])), ("bc", pair("b", "c", &[]))],
    );
    let f = validate(&t);
    let spof = find(&f, Code::SinglePointOfFailure);
    assert_eq!(spof.len(), 1);
    assert_eq!(spof[0].element, "node b");
    let un = find(&f, Code::UnconnectedNode);
    assert_eq!(un.len(), 1);
    assert_eq!(un[0].element, "node lonely");
    // A triangle has no single point of failure.
    let t = topo(vec![("a", single()), ("b", single()), ("c", single())], vec![("ab", pair("a", "b", &[])), ("bc", pair("b", "c", &[])), ("ca", pair("c", "a", &[]))]);
    assert!(find(&validate(&t), Code::SinglePointOfFailure).is_empty());
}

#[test]
fn hints_are_not_shown_next_to_errors() {
    let mut t = sample();
    t.connections.insert(n("bad"), pair("api", "ghost", &[]));
    assert!(validate(&t).iter().all(|f| f.severity == Severity::Error));
}

// ---- translator ----

fn slot(node: &str, index: u16) -> Slot {
    Slot { node: n(node), index }
}

#[test]
fn a_may_reach_b_never_gives_b_reaches_a() {
    let t = topo(vec![("a", single()), ("b", with_service(single(), "web", "localhost", 80))], vec![("ab", pair("a", "b", &["web"]))]);
    let plan = compile(&t, &Instances::new()).unwrap();
    assert!(plan.may_open(&slot("a", 0), &slot("b", 0)));
    assert!(!plan.may_open(&slot("b", 0), &slot("a", 0)));
    let adm = plan.admissions();
    assert_eq!(adm.len(), 2);
    assert!(adm.iter().any(|x| x.member == slot("a", 0) && x.role == Role::Initiate));
    assert!(adm.iter().any(|x| x.member == slot("b", 0) && x.role == Role::Accept));
    // The member that opens is never allowed to accept on the same channel, and vice versa.
    assert!(!adm.iter().any(|x| x.member == slot("a", 0) && x.role == Role::Accept));
    assert!(!adm.iter().any(|x| x.member == slot("b", 0) && x.role == Role::Initiate));
}

#[test]
fn spokes_reach_the_hub_and_not_each_other() {
    let t = topo(vec![("hub", single()), ("a", single()), ("b", single())], vec![("bus", star("hub", &["a", "b"], &[]))]);
    let plan = compile(&t, &Instances::new()).unwrap();
    assert_eq!(plan.channels.len(), 1);
    assert_eq!(plan.channels[0].builders, 2);
    assert!(plan.may_open(&slot("a", 0), &slot("hub", 0)));
    assert!(plan.may_open(&slot("b", 0), &slot("hub", 0)));
    assert!(!plan.may_open(&slot("hub", 0), &slot("a", 0)));
    assert!(!plan.may_open(&slot("a", 0), &slot("b", 0)));
    assert!(!plan.may_open(&slot("b", 0), &slot("a", 0)));
}

#[test]
fn a_many_node_gets_one_channel_per_machine() {
    let t = sample();
    let mut inst = Instances::new();
    inst.insert(n("api"), 3);
    let plan = compile(&t, &inst).unwrap();
    let api_db: Vec<_> = plan.channels.iter().filter(|c| c.key.connection == n("api-db")).collect();
    assert_eq!(api_db.len(), 3);
    assert_eq!(api_db[0].services, vec![(n("postgres"), Target::new("127.0.0.1", 5432).unwrap())]);
    // A `many` node with no machines yet has no channels; the single partner does.
    let plan = compile(&t, &Instances::new()).unwrap();
    assert!(plan.channels.iter().all(|c| c.key.connection != n("api-db")));
    assert_eq!(plan.channels.iter().filter(|c| c.key.connection == n("partner-db")).count(), 1);
}

#[test]
fn machines_beyond_the_limit_or_for_unknown_nodes_are_refused() {
    let t = sample();
    let mut inst = Instances::new();
    inst.insert(n("api"), 6);
    assert_eq!(compile(&t, &inst), Err(CompileError::TooManyMachines { node: n("api"), count: 6, allowed: 5 }));
    let mut inst = Instances::new();
    inst.insert(n("db"), 2);
    assert!(matches!(compile(&t, &inst), Err(CompileError::TooManyMachines { .. })));
    let mut inst = Instances::new();
    inst.insert(n("ghost"), 1);
    assert_eq!(compile(&t, &inst), Err(CompileError::UnknownNode(n("ghost"))));
}

#[test]
fn child_settings_are_fixed_and_hold_no_secret() {
    let a = child_settings(Role::Accept, 8, 86400);
    let i = child_settings(Role::Initiate, 8, 86400);
    let get = |v: &Vec<(&'static str, String)>, k: &str| v.iter().find(|(x, _)| *x == k).map(|(_, y)| y.clone());
    for v in [&a, &i] {
        assert_eq!(get(v, "CT_CHANNEL_REQUIRE_PEER_GRANT").as_deref(), Some("1"));
        assert_eq!(get(v, "CT_MESH_E2E").as_deref(), Some("pq-required"));
        assert_eq!(get(v, "CT_CHANNEL_REVOCATION").as_deref(), Some("require"));
        assert_eq!(get(v, "CT_CHANNEL_GRANT_RECHECK_GRACE_SECS").as_deref(), Some("86400"));
    }
    assert_eq!(get(&a, "CT_CHANNEL_SERVE_CONCURRENCY").as_deref(), Some("8"));
    assert_eq!(get(&i, "CT_CHANNEL_SERVE_CONCURRENCY"), None);
}

// ---- diff ----

fn widening(a: &Topology, b: &Topology) -> bool {
    widens(&diff(a, b))
}

#[test]
fn diff_marks_every_extension_and_no_narrowing() {
    let base = sample();
    assert!(diff(&base, &base).is_empty());

    let mut b = base.clone();
    b.connections.insert(n("db-api"), pair("db", "partner", &[]));
    assert!(widening(&base, &b), "a new connection");
    assert!(!widening(&b, &base), "removing it");

    let mut b = base.clone();
    b.connections.get_mut(&n("api-db")).unwrap().path = PathPref::RelayOnly;
    assert!(!widening(&base, &b), "relay-only narrows");
    assert!(widening(&b, &base), "any widens");

    let mut b = base.clone();
    b.nodes.get_mut(&n("db")).unwrap().services.insert(n("redis"), Target::new("127.0.0.1", 6379).unwrap());
    assert!(!widening(&base, &b), "an unused service gives nobody anything");
    b.connections.get_mut(&n("api-db")).unwrap().uses.insert(n("redis"));
    assert!(widening(&base, &b), "using it does");

    let mut b = base.clone();
    b.nodes.get_mut(&n("db")).unwrap().services.insert(n("postgres"), Target::new("127.0.0.1", 5433).unwrap());
    assert!(widening(&base, &b), "another target behind the same name");

    let mut b = base.clone();
    b.nodes.get_mut(&n("api")).unwrap().kind = Kind::Many { max: 9 };
    assert!(widening(&base, &b));
    assert!(!widening(&b, &base));

    let mut b = base.clone();
    b.nodes.get_mut(&n("db")).unwrap().guest = true;
    assert!(widening(&base, &b), "somebody else's machine");

    let mut b = base.clone();
    b.nodes.get_mut(&n("db")).unwrap().labels.insert(n("prod"));
    assert!(!widening(&base, &b));
    assert_eq!(diff(&base, &b).len(), 1);

    // Turning a connection around is a new right for the other side.
    let mut b = base.clone();
    b.connections.insert(n("partner-db"), pair("db", "partner", &["postgres"]));
    assert!(widening(&base, &b));

    let mut b = base.clone();
    b.name = n("renamed");
    assert!(!widening(&base, &b));
}

#[test]
fn diff_names_the_element() {
    let base = sample();
    let mut b = base.clone();
    b.connections.remove(&n("partner-db"));
    let d = diff(&base, &b);
    assert_eq!(d.len(), 1);
    assert_eq!(d[0].element, "connection partner-db");
    assert_eq!(d[0].kind, ChangeKind::Removed);
}

// ---- file ----

const GOOD: &str = r#"{
  "format": "ct-topology/2", "name": "orders",
  "nodes": {
    "db":  {"kind": "single", "services": {"postgres": "127.0.0.1:5432"}},
    "api": {"kind": "many", "max": 5, "labels": ["backend"]},
    "partner": {"kind": "single", "guest": true}
  },
  "connections": {
    "api-db": {"from": "api", "to": "db", "use": ["postgres"], "path": "relay-only"},
    "bus": {"hub": "db", "spokes": ["api"]}
  }
}"#;

fn bad(text: &str, at: &str) {
    let e = parse_json(text).expect_err(text);
    assert!(e.at.contains(at) || e.reason.contains(at), "error {e} does not name {at}");
}

#[test]
fn the_file_reads_and_writes() {
    let t = parse_json(GOOD).unwrap();
    assert_eq!(t.nodes.len(), 3);
    assert_eq!(t.connections[&n("api-db")].path, PathPref::RelayOnly);
    assert_eq!(parse_json(&to_json(&t)).unwrap(), t);
}

#[test]
fn the_file_reader_is_strict() {
    bad(&GOOD.replace("ct-topology/2", "ct-topology/1"), "format");
    bad(&GOOD.replace("\"name\": \"orders\"", "\"name\": \"Orders\""), "name");
    bad(&GOOD.replace("\"labels\": [\"backend\"]", "\"labels\": [\"backend\", \"backend\"]"), "twice");
    bad(&GOOD.replace("127.0.0.1:5432", "127.0.0.1"), "service postgres");
    bad(&GOOD.replace("127.0.0.1:5432", "127.0.0.1:0"), "port");
    bad(&GOOD.replace("127.0.0.1:5432", "127.0.0.1:70000"), "port");
    bad(&GOOD.replace("\"kind\": \"many\", \"max\": 5", "\"kind\": \"many\""), "node api");
    bad(&GOOD.replace("\"kind\": \"single\", \"services\"", "\"kind\": \"single\", \"max\": 2, \"services\""), "node db");
    bad(&GOOD.replace("\"kind\": \"many\"", "\"kind\": \"lots\""), "node api");
    bad(&GOOD.replace("\"path\": \"relay-only\"", "\"path\": \"fast\""), "connection api-db");
    bad(&GOOD.replace("\"from\": \"api\", \"to\": \"db\"", "\"from\": \"api\", \"to\": \"db\", \"hub\": \"db\""), "connection api-db");
    bad(&GOOD.replace("\"from\": \"api\", \"to\": \"db\", ", ""), "connection api-db");
    bad(&GOOD.replace("\"guest\": true", "\"guest\": true, \"owner\": \"x\""), "unknown field");
    bad(&GOOD.replace("\"api-db\": {", "\"bus\": {"), "twice");
    bad(&GOOD.replace("\"db\":  {", "\"DB\":  {"), "node DB");
}

#[test]
fn the_file_reader_has_limits() {
    assert!(parse_json(&" ".repeat(limits::MAX_INPUT_BYTES + 1)).is_err());
    let deep = format!("{}1{}", "[".repeat(100_000), "]".repeat(100_000));
    let e = parse_json(&deep).unwrap_err();
    assert!(e.reason.contains("nested deeper"), "{e}");
    // Brackets inside strings do not count.
    let s = GOOD.replace("orders", &"[".repeat(30));
    assert!(!parse_json(&s).unwrap_err().reason.contains("nested"));
    // Too many nodes.
    let mut nodes = String::new();
    for i in 0..=limits::MAX_NODES {
        nodes.push_str(&format!("\"n{i}\":{{\"kind\":\"single\"}},"));
    }
    nodes.pop();
    let text = format!("{{\"format\":\"ct-topology/2\",\"name\":\"x\",\"nodes\":{{{nodes}}}}}");
    assert!(parse_json(&text).unwrap_err().to_string().contains("nodes"));
}

// ----------------------------------------------------------- bounds that count machines

fn hubbed() -> Topology {
    topo(vec![("hub", with_service(single(), "web", "localhost", 80)), ("a", single()), ("b", single())], vec![("bus", star("hub", &["a", "b"], &["web"]))])
}

#[test]
fn a_star_cap_counts_machines_not_nodes() {
    // Two spoke nodes of kind many with 20 machines each: two nodes, forty machines.
    let mut t = hubbed();
    for s in ["m1", "m2"] {
        let mut node = single();
        node.kind = Kind::Many { max: 20 };
        t.nodes.insert(n(s), node);
    }
    t.connections.insert(n("bus"), star("hub", &["m1", "m2"], &[]));
    fires(&t, Code::StarTooLarge, "connection bus");

    // One node with exactly the cap is fine.
    let mut t = hubbed();
    let mut node = single();
    node.kind = Kind::Many { max: limits::MAX_SPOKES as u16 };
    t.nodes.insert(n("m1"), node);
    t.connections.insert(n("bus"), star("hub", &["m1"], &[]));
    assert!(find(&validate(&t), Code::StarTooLarge).is_empty());
}

#[test]
fn what_a_topology_compiles_to_is_bounded_in_validation() {
    // One node of up to 200 machines connected to many single nodes: 400 lines per connection.
    let build = |conns: usize| {
        let mut t = topo(vec![], vec![]);
        let mut m = single();
        m.kind = Kind::Many { max: limits::MAX_INSTANCES };
        t.nodes.insert(n("m"), m);
        for i in 0..conns {
            t.nodes.insert(n(&format!("s{i}")), single());
            t.connections.insert(n(&format!("c{i}")), pair("m", &format!("s{i}"), &[]));
        }
        t
    };
    let at_limit = limits::MAX_ADMISSIONS / (2 * limits::MAX_INSTANCES as usize);
    assert!(find(&validate(&build(at_limit)), Code::TooManyAdmissions).is_empty());
    fires(&build(at_limit + 1), Code::TooManyAdmissions, "topology");
    // No instances needed to know: the largest size is what counts.
    assert!(compile(&build(at_limit + 1), &Instances::new()).is_err());
}

#[test]
fn stars_count_their_lines_one_for_the_hub_and_one_per_spoke_machine() {
    // 10 hubs with 61 stars each over the same 32 spokes: 33 lines per star.
    let build = |per_hub: usize| {
        let mut t = Topology { name: n("lab"), nodes: Default::default(), connections: Default::default() };
        for s in 0..32 {
            t.nodes.insert(n(&format!("s{s}")), single());
        }
        let spokes: Vec<String> = (0..32).map(|s| format!("s{s}")).collect();
        let spokes: Vec<&str> = spokes.iter().map(|x| x.as_str()).collect();
        for h in 0..10 {
            t.nodes.insert(n(&format!("h{h}")), with_service(single(), "web", "localhost", 80));
            for k in 0..per_hub {
                t.connections.insert(n(&format!("c{h}-{k}")), star(&format!("h{h}"), &spokes, &["web"]));
            }
        }
        t
    };
    // 600 stars x 33 = 19 800 lines; 610 x 33 = 20 130.
    assert!(find(&validate(&build(60)), Code::TooManyAdmissions).is_empty());
    fires(&build(61), Code::TooManyAdmissions, "topology");
}
