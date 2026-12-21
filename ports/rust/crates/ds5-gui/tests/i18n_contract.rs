use ds5_gui::i18n::{Lang, Tr};
use ds5_gui::{BUNDLED_NOTICE_TEXT, BUNDLED_THIRD_PARTY_LICENSES};

fn has_cyrillic(s: &str) -> bool {
    s.chars().any(|c| ('\u{0400}'..='\u{04FF}').contains(&c))
}

#[test]
fn i18n_ru_and_en_keys_are_complete_and_en_has_zero_cyrillic_ux_002() {
    for &key in Tr::ALL {
        let ru = key.get(Lang::Ru);
        let en = key.get(Lang::En);
        assert!(!ru.trim().is_empty(), "empty RU text for {key:?}");
        assert!(!en.trim().is_empty(), "empty EN text for {key:?}");
        assert!(
            !has_cyrillic(en),
            "UX-002 violation: Cyrillic leaked into EN key {key:?}: '{en}'"
        );
    }
    assert_eq!(Lang::Ru.toggle(), Lang::En);
    assert_eq!(Lang::En.toggle(), Lang::Ru);
}

#[test]
fn bundled_legal_notices_and_licenses_embedded_offline_legal_001() {
    assert!(BUNDLED_NOTICE_TEXT.contains("DS5SenseLink"));
    assert!(BUNDLED_NOTICE_TEXT.contains("Apache"));
    assert!(BUNDLED_THIRD_PARTY_LICENSES.contains("MIT"));
    assert!(BUNDLED_THIRD_PARTY_LICENSES.contains("Apache-2.0"));
}
