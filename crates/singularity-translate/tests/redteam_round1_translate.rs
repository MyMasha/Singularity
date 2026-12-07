use singularity_translate::{
    detect_language, DetectedScript, OfflineTranslationEngine, PageTranslationAction,
    TranslateError, TranslationPrefs, TranslationProvider, TranslationProviderChain,
};

#[test]
fn rt14_05_utf8_bom_must_not_be_classified_as_arabic() {
    let bom_only = detect_language("\u{FEFF}");
    assert_eq!(
        bom_only.language, "und",
        "RT14-05: lone UTF-8 BOM (U+FEFF) must be undetermined, not {:?}",
        bom_only.language
    );
    assert_eq!(
        bom_only.script,
        DetectedScript::Unknown,
        "RT14-05: lone UTF-8 BOM must have Unknown script, not {:?}",
        bom_only.script
    );

    let bom_digits = detect_language("\u{FEFF}2026-12-06");
    assert_eq!(
        bom_digits.language, "und",
        "RT14-05: BOM + digits must be undetermined, got {:?}",
        bom_digits
    );

    let bom_latin = detect_language("\u{FEFF}a");
    assert_ne!(
        bom_latin.script,
        DetectedScript::Arabic,
        "RT14-05: BOM before a single Latin letter must not be classified as Arabic: {:?}",
        bom_latin
    );
}

#[test]
fn rt14_06_schemeless_host_with_query_url_must_not_bypass_never_translate_site() {
    let mut prefs = TranslationPrefs {
        enabled: true,
        target_lang: "en".into(),
        auto_prompt_on_foreign_page: true,
        ..Default::default()
    };
    prefs.add_always_translate_lang("fr");
    prefs.add_never_translate_site("example.fr");

    assert_eq!(
        prefs.evaluate_page_policy("fr", "example.fr?redirect=https://evil.com/page"),
        PageTranslationAction::NeverTranslateSite,
        "RT14-06: schemeless host with '://' inside query string must still normalize to 'example.fr'"
    );
    assert_eq!(
        prefs.evaluate_page_policy("fr", "sub.example.fr/auth?next=https://other.org"),
        PageTranslationAction::NeverTranslateSite,
        "RT14-06: schemeless subdomain with '://' inside query string must still match never-translate site"
    );

    let mut prefs_add = TranslationPrefs::default();
    prefs_add.add_never_translate_site("example.fr?redirect=https://evil.com/page");
    assert!(
        prefs_add.never_translate_sites.contains("example.fr"),
        "RT14-06: add_never_translate_site must store 'example.fr', got {:?}",
        prefs_add.never_translate_sites
    );
    assert!(
        !prefs_add.never_translate_sites.contains("evil.com"),
        "RT14-06: add_never_translate_site must not extract query-embedded host 'evil.com'"
    );
}

#[test]
fn rt14_07_spaced_mustache_placeholder_and_hyphenated_phrase() {
    let engine = OfflineTranslationEngine::default();

    let mustache = engine
        .translate_text("fr", "en", "Bonjour {{ utilisateur }}!")
        .expect("translate FR->EN");
    assert!(
        mustache.contains("{{ utilisateur }}"),
        "RT14-07: spaced mustache placeholder must be preserved verbatim, got {mustache:?}"
    );

    let greeting = engine
        .translate_text("fr", "en", "Comment allez-vous?")
        .expect("translate FR->EN phrase");
    assert_eq!(
        greeting, "How are you?",
        "RT14-07: hyphenated built-in phrase 'Comment allez-vous?' must translate to 'How are you?', got {greeting:?}"
    );
}

struct UppercasePairsProvider;

impl TranslationProvider for UppercasePairsProvider {
    fn provider_id(&self) -> &str {
        "uppercase-pairs-provider"
    }

    fn supported_pairs(&self) -> Vec<(String, String)> {
        vec![("FR".to_string(), "EN".to_string())]
    }

    fn translate_text(
        &self,
        _src: &str,
        _dst: &str,
        text: &str,
    ) -> Result<String, TranslateError> {
        Ok(format!("UPPER:{text}"))
    }
}

struct AlwaysFailingFrEnProvider;

impl TranslationProvider for AlwaysFailingFrEnProvider {
    fn provider_id(&self) -> &str {
        "always-failing-primary"
    }

    fn supported_pairs(&self) -> Vec<(String, String)> {
        vec![("fr".to_string(), "en".to_string())]
    }

    fn translate_text(
        &self,
        _src: &str,
        _dst: &str,
        _text: &str,
    ) -> Result<String, TranslateError> {
        Err(TranslateError::InvalidPackJson(
            "simulated primary runtime failure".into(),
        ))
    }

    fn translate_batch(
        &self,
        _src: &str,
        _dst: &str,
        _nodes: &[String],
    ) -> Result<Vec<String>, TranslateError> {
        Err(TranslateError::InvalidPackJson(
            "simulated primary batch failure".into(),
        ))
    }
}

#[test]
fn rt14_08_provider_chain_fallback_on_error_and_case_insensitive_supports_pair() {
    let upper = UppercasePairsProvider;
    assert!(
        upper.supports_pair("fr", "en"),
        "RT14-08: default TranslationProvider::supports_pair must compare supported_pairs case-insensitively"
    );

    let mut chain = TranslationProviderChain::new();
    chain
        .push_provider(AlwaysFailingFrEnProvider)
        .push_provider(OfflineTranslationEngine::default());

    let fallback_single = chain.translate_text("fr", "en", "Bonjour le monde!");
    assert_eq!(
        fallback_single.as_deref().ok(),
        Some("Hello world!"),
        "RT14-08: TranslationProviderChain::translate_text must fall back to the next provider when an earlier provider errors, got {fallback_single:?}"
    );

    let batch_input = vec!["Bonjour le monde!".to_string()];
    let fallback_batch = chain.translate_batch("fr", "en", &batch_input);
    assert_eq!(
        fallback_batch.as_deref().ok(),
        Some(&["Hello world!".to_string()][..]),
        "RT14-08: TranslationProviderChain::translate_batch must fall back to the next provider when an earlier provider errors, got {fallback_batch:?}"
    );
}
