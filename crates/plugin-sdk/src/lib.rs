#[cfg(all(test, feature = "typescript"))]
mod tests {
    use ts_rs::TS;

    #[derive(serde::Serialize, TS)]
    #[serde(rename_all = "camelCase")]
    struct ContractFixture {
        config_revision: String,
    }

    #[test]
    fn typescript_feature_respects_serde_field_names() {
        let value = ContractFixture {
            config_revision: "42".to_owned(),
        };
        assert_eq!(
            serde_json::to_string(&value).unwrap(),
            r#"{"configRevision":"42"}"#
        );
        assert!(
            ContractFixture::decl(&ts_rs::Config::default()).contains("configRevision: string")
        );
    }
}
