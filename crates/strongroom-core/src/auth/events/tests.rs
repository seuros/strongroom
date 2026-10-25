use super::*;

/// The migration that last defined the feed's index and notify trigger.
const FEED_SQL: &str = include_str!("../../../migrations/011_recovery.sql");

#[test]
fn cursors_are_opaque_strict_and_round_trip() {
    let cursor = EventCursor { xact: 0x0102_0304_0506_0708, id: Uuid::max() };
    let wire = cursor.encode();
    assert_eq!(wire.len(), 34);
    assert_eq!(wire.parse::<EventCursor>(), Ok(cursor));
    assert_eq!(cursor.to_string(), wire);
    let zero = EventCursor { xact: 0, id: Uuid::nil() };
    assert_eq!(zero.encode().parse::<EventCursor>(), Ok(zero));
    let mut versioned = [0u8; 25];
    versioned[0] = 2;
    for wire in [
        String::new(),
        wire[1..].to_owned(),
        format!("{wire}A"),
        format!("{}=", &wire[..33]),
        Base64UrlUnpadded::encode_string(&versioned),
        "x".repeat(34),
        Uuid::nil().to_string(),
    ] {
        assert_eq!(wire.parse::<EventCursor>(), Err(InvalidCursor), "{wire:?}");
    }
}

#[test]
fn page_sizes_are_bounded() {
    assert_eq!(EventLimit::DEFAULT.get(), 100);
    for (limit, ok) in [(0, false), (1, true), (500, true), (501, false), (u16::MAX, false)] {
        assert_eq!(EventLimit::new(limit).is_some(), ok, "{limit}");
    }
}

/// The query, the partial index and the notify trigger must agree on what the
/// feed leaves out, or the planner cannot use the index or a listener misses one.
#[test]
fn the_feed_query_index_and_trigger_leave_out_the_same_events() {
    let quoted = FEED_EXCLUDED.map(|kind| format!("'{kind}'"));
    let index = &FEED_SQL[FEED_SQL.find("CREATE INDEX events_feed_idx").expect("index")..];
    let trigger = &FEED_SQL[FEED_SQL.find("CREATE TRIGGER events_notify").expect("trigger")..];
    for (label, sql) in [
        ("first page", FIRST_PAGE_SQL),
        ("next page", NEXT_PAGE_SQL),
        ("oldest", OLDEST_SQL),
        ("index", index),
        ("trigger", trigger),
    ] {
        let list = &sql[sql.find("event_type NOT IN (").expect("type list")..];
        let list = &list[..list.find(')').expect("closed list")];
        let named: Vec<&str> =
            list["event_type NOT IN (".len()..].split(',').map(str::trim).collect();
        assert_eq!(named, quoted, "{label}");
        assert!(!sql[..sql.find("event_type NOT IN (").expect("list")].contains("event_type IN ("));
    }
    for sql in [FIRST_PAGE_SQL, NEXT_PAGE_SQL] {
        assert!(sql.contains("e.xact_id IS NOT NULL"));
        assert!(sql.contains("e.xact_id < pg_snapshot_xmin(pg_current_snapshot())"));
        assert!(sql.contains("ORDER BY e.xact_id, e.id"));
    }
    assert!(!FIRST_PAGE_SQL.contains("$4"));
    assert!(NEXT_PAGE_SQL.contains("(e.xact_id, e.id) > ($4::text::xid8, $5::uuid)"));
    assert!(index.contains(concat!(
        "(app_id, xact_id, id)\n",
        "    WHERE xact_id IS NOT NULL AND event_type NOT IN ('Issue', 'Rotate');"
    )));
}
