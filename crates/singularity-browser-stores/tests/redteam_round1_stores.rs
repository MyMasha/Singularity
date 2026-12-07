use singularity_browser_stores::bookmarks_store::{
    BookmarkNodeKind, BookmarksStore, NewBookmarkNode, SmartFolderRule, ROOT_BOOKMARK_BAR,
};
use singularity_browser_stores::profiles::{ContainerDomainRule, ContainerRegistry};

fn new_url_node(title: &str, url: &str) -> NewBookmarkNode {
    NewBookmarkNode {
        parent_id: ROOT_BOOKMARK_BAR.to_string(),
        position: None,
        kind: BookmarkNodeKind::Url,
        title: title.to_string(),
        url: Some(url.to_string()),
        nickname: None,
        description: None,
        tags: Vec::new(),
        icon_only: false,
        custom_icon: None,
    }
}

#[test]
fn redteam_15_04_smart_folder_excludes_in_trash_and_matches_unicode_domain() {
    let mut store = BookmarksStore::new();
    let trashed_id = store
        .add_node(new_url_node("Secret Old Page", "https://secret.example/old"), 1_000)
        .expect("add trashed bookmark");
    store
        .soft_delete(&trashed_id, 1_010)
        .expect("move bookmark to trash");

    let trash_rule = SmartFolderRule {
        id: "sf-trash-probe".into(),
        name: "Trash Probe".into(),
        query: "in:trash".into(),
        tags: Vec::new(),
        domain_contains: None,
        min_visits: None,
        created_after_unix: None,
        has_note: false,
        limit: None,
    };
    let trash_results = store.evaluate_smart_folder(&trash_rule);
    assert!(
        trash_results.is_empty(),
        "REDTEAM-15-04: evaluate_smart_folder must never return trashed bookmarks even when query contains 'in:trash', got {:?}",
        trash_results.iter().map(|n| &n.id).collect::<Vec<_>>()
    );

    store
        .add_node(
            new_url_node("Stadt München", "https://münchen.de/nachrichten"),
            1_020,
        )
        .expect("add unicode domain bookmark");
    let unicode_rule = SmartFolderRule {
        id: "sf-unicode-domain".into(),
        name: "München".into(),
        query: String::new(),
        tags: Vec::new(),
        domain_contains: Some("MÜNCHEN".into()),
        min_visits: None,
        created_after_unix: None,
        has_note: false,
        limit: None,
    };
    let unicode_results = store.evaluate_smart_folder(&unicode_rule);
    assert_eq!(
        unicode_results.len(),
        1,
        "REDTEAM-15-04: evaluate_smart_folder domain_contains must match Unicode domains case-insensitively ('MÜNCHEN' vs 'münchen.de')"
    );
}

#[test]
fn redteam_15_05_container_exact_domain_beats_wildcard_and_ignores_dangling_container() {
    let mut reg = ContainerRegistry::new();
    reg.add_domain_rule(ContainerDomainRule {
        domain_pattern: "*.example.com".into(),
        container_id: "work".into(),
        ask_before_switch: false,
    })
    .expect("add wildcard rule");
    reg.add_domain_rule(ContainerDomainRule {
        domain_pattern: "example.com".into(),
        container_id: "banking".into(),
        ask_before_switch: true,
    })
    .expect("add exact rule");

    let (resolved, ask) = reg
        .resolve_container_for_host("example.com")
        .expect("resolve exact host");
    assert_eq!(
        resolved.id, "banking",
        "REDTEAM-15-05: exact domain rule 'example.com' must beat wildcard '*.example.com'"
    );
    assert!(ask);

    // Dangling rule with a longer pattern must not shadow a valid matching fallback container.
    reg.add_domain_rule(ContainerDomainRule {
        domain_pattern: "*.fallback.org".into(),
        container_id: "personal".into(),
        ask_before_switch: false,
    })
    .expect("add valid wildcard fallback");
    reg.domain_rules.push(ContainerDomainRule {
        domain_pattern: "portal.fallback.org".into(),
        container_id: "nonexistent-deleted-container".into(),
        ask_before_switch: false,
    });

    let fallback = reg.resolve_container_for_host("portal.fallback.org");
    assert_eq!(
        fallback.map(|(c, _)| c.id.as_str()),
        Some("personal"),
        "REDTEAM-15-05: resolve_container_for_host must ignore rules referencing a dangling container_id and fall back to valid matching rules"
    );
}

#[test]
fn redteam_15_10_noop_sort_folder_preserves_redo_stack() {
    let mut store = BookmarksStore::new();
    store
        .add_node(new_url_node("Alpha", "https://alpha.example/"), 1_000)
        .expect("add Alpha");
    store
        .add_node(new_url_node("Beta", "https://beta.example/"), 1_001)
        .expect("add Beta");
    store
        .add_node(new_url_node("Gamma", "https://gamma.example/"), 1_002)
        .expect("add Gamma");

    assert!(store.undo(), "undo adding Gamma");
    assert!(store.can_redo());
    assert_eq!(store.redo_len(), 1);
    let undo_len_before = store.undo_len();

    // Remaining children ["Alpha", "Beta"] are already sorted — sorting is a pure no-op.
    store
        .sort_folder_by_name(ROOT_BOOKMARK_BAR, true)
        .expect("sort already-sorted folder");

    assert!(
        store.can_redo(),
        "REDTEAM-15-10: no-op sort_folder_by_name must not wipe the redo stack"
    );
    assert_eq!(store.redo_len(), 1);
    assert_eq!(
        store.undo_len(),
        undo_len_before,
        "REDTEAM-15-10: no-op sort_folder_by_name must not push an empty undo transaction"
    );
}
