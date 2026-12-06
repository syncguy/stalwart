// SMTP-GREET-01: independent, versioned local extensions configuration.
// No Registry properties, expression evaluation, or per-session file I/O.
use crate::{
    Core,
    config::server::{Listeners, ServerProtocol},
};
use registry::schema::prelude::ObjectType;
use serde::Deserialize;
use std::path::Path;
use store::registry::bootstrap::Bootstrap;

const FILE_NAME: &str = "extensions.json";

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Extensions {
    version: u32,
    smtp: SmtpExtensions,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SmtpExtensions {
    greeting: GreetingPolicyConfig,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GreetingPolicyConfig {
    pub reject_bare_ip: bool,
    pub reject_bracketed_ip: bool,
    pub tarpit_seconds: u32,
    listeners: Option<Vec<String>>,
}

impl GreetingPolicyConfig {
    async fn read(config_path: &Path, bootstrap: bool) -> Result<Self, String> {
        if config_path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.eq_ignore_ascii_case(FILE_NAME))
        {
            return Err(format!("{FILE_NAME} is reserved for local extensions"));
        }
        let path = config_path.with_file_name(FILE_NAME);
        match tokio::fs::read_to_string(&path).await {
            Ok(contents) => Self::parse(&contents).map_err(|err| {
                format!("Invalid extensions configuration {}: {err}", path.display())
            }),
            // Only the initial setup (no configured store) can omit the file.
            // In normal operation absence is an error, including cold restart
            // after accidental removal; never silently disable policy.
            Err(err) if bootstrap && err.kind() == std::io::ErrorKind::NotFound => {
                Ok(Self::default())
            }
            Err(err) => Err(format!(
                "Cannot read extensions configuration {}: {err}",
                path.display()
            )),
        }
    }

    fn parse(contents: &str) -> Result<Self, String> {
        // Windows Notepad can write a UTF-8 BOM.
        let contents = contents.strip_prefix('\u{feff}').unwrap_or(contents);
        // Serde derives also accept positional arrays for structs, and Option
        // treats explicit null as absence. Require the documented JSON shapes.
        let shape: serde_json::Value =
            serde_json::from_str(contents).map_err(|err| err.to_string())?;
        let greeting = shape
            .as_object()
            .and_then(|root| root.get("smtp"))
            .and_then(serde_json::Value::as_object)
            .and_then(|smtp| smtp.get("greeting"))
            .and_then(serde_json::Value::as_object)
            .ok_or("extensions, smtp and smtp.greeting must be JSON objects")?;
        if let Some(listeners) = greeting.get("listeners")
            && !listeners.is_array()
        {
            return Err("listeners must be an array of strings when present".into());
        }

        // Parse the original text, not Value: preserve duplicate-field errors
        // (a Value would retain only the last occurrence of a duplicate key).
        let extensions: Extensions =
            serde_json::from_str(contents).map_err(|err| err.to_string())?;
        if extensions.version != 1 {
            return Err(format!(
                "Unsupported extensions version {}",
                extensions.version
            ));
        }
        let config = extensions.smtp.greeting;
        if let Some(names) = &config.listeners
            && (names.is_empty()
                || names.iter().enumerate().any(|(index, name)| {
                    name.is_empty() || name.trim() != name || names[..index].contains(name)
                }))
        {
            return Err("listeners must contain distinct, nonempty listener names".into());
        }
        Ok(config)
    }

    pub fn applies_to(&self, listener: &str) -> bool {
        (self.reject_bare_ip || self.reject_bracketed_ip)
            && self
                .listeners
                .as_ref()
                .is_none_or(|names| names.iter().any(|name| name == listener))
    }

    fn validate_scope(&self, listeners: &Listeners) -> Result<(), String> {
        if let Some(names) = &self.listeners {
            for name in names {
                // Use the list already parsed from the existing Registry.
                // No additional lookup, and no silently ignored typo.
                if listeners
                    .servers
                    .iter()
                    .filter(|server| server.id == *name && server.protocol == ServerProtocol::Smtp)
                    .count()
                    != 1
                {
                    return Err(format!(
                        "Unknown or ambiguous SMTP listener {name:?} in {FILE_NAME}"
                    ));
                }
            }
        }
        Ok(())
    }
}

impl Core {
    // Only actual server startup, not store CLI operations or Registry reload.
    // Reuse the parsed/bound listener list (listener names are fixed at startup).
    pub(crate) async fn load_greeting_policy(&mut self, bp: &mut Bootstrap, listeners: &Listeners) {
        let result =
            GreetingPolicyConfig::read(bp.registry.path(), bp.registry.is_bootstrap_mode())
                .await
                .and_then(|config| {
                    // The recovery listener is HTTP-only; permit normal recovery/setup.
                    if !bp.registry.is_recovery_mode() && !bp.registry.is_bootstrap_mode() {
                        config.validate_scope(listeners)?;
                    }
                    Ok(config)
                });
        self.smtp.session.ehlo.greeting_policy = match result {
            Ok(config) => Some(config),
            Err(error) => {
                // Cold startup retains Invalid instead of silently substituting Disabled.
                bp.build_error(ObjectType::MtaStageEhlo.singleton(), error);
                None
            }
        };
    }

    // Changing the local file requires restart. Registry reload must neither
    // reread a missing/broken file nor validate against new, unbound listeners.
    // AllowedIp itself remains live through the new Core's Security snapshot.
    pub(crate) fn retain_greeting_policy(&mut self, previous: &Core) {
        self.smtp.session.ehlo.greeting_policy = previous.smtp.session.ehlo.greeting_policy.clone();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::server::Listener;

    const DEFAULT: &str = include_str!("../../../../../../resources/extensions.json");

    #[test]
    fn default_sample_and_independent_settings() {
        let config = GreetingPolicyConfig::parse(DEFAULT).unwrap();
        assert_eq!(config, GreetingPolicyConfig::default());
        assert!(!config.applies_to("smtp"));
        for bare in [false, true] {
            for bracketed in [false, true] {
                let text = format!(
                    r#"{{"version":1,"smtp":{{"greeting":{{"rejectBareIp":{bare},"rejectBracketedIp":{bracketed},"tarpitSeconds":45}}}}}}"#
                );
                let config = GreetingPolicyConfig::parse(&text).unwrap();
                assert_eq!(config.reject_bare_ip, bare);
                assert_eq!(config.reject_bracketed_ip, bracketed);
                assert_eq!(config.tarpit_seconds, 45);
                assert_eq!(config.applies_to("smtp"), bare || bracketed);
            }
        }
        assert_eq!(
            GreetingPolicyConfig::parse(&format!("\u{feff}{DEFAULT}")).unwrap(),
            config
        );
    }

    #[test]
    fn strict_json_missing_unknown_duplicate_wrong_type_and_version() {
        for text in [
            "",
            "{}",
            "null",
            &DEFAULT.replace("\"version\": 1", "\"version\": 2"),
            &DEFAULT.replace("\"version\": 1", "\"version\": 1, \"extra\": true"),
            &DEFAULT.replace("\"rejectBareIp\": false,", ""),
            &DEFAULT.replace("rejectBareIp", "rejectBareIPP"),
            &DEFAULT.replace(
                "\"rejectBareIp\": false",
                "\"rejectBareIp\": false, \"rejectBareIp\": true",
            ),
            &DEFAULT.replace("\"rejectBareIp\": false", "\"rejectBareIp\": \"false\""),
            &DEFAULT.replace("\"tarpitSeconds\": 0", "\"tarpitSeconds\": -1"),
            &DEFAULT.replace("\"tarpitSeconds\": 0", "\"tarpitSeconds\": 0.5"),
            &DEFAULT.replace("\"tarpitSeconds\": 0", "\"tarpitSeconds\": 4294967296"),
            &DEFAULT.replace("\"tarpitSeconds\": 0", "\"tarpitSeconds\": null"),
        ] {
            assert!(GreetingPolicyConfig::parse(text).is_err(), "{text}");
        }
    }

    #[test]
    fn strict_object_shapes_and_listener_values() {
        for text in [
            r#"[1,{"greeting":{"rejectBareIp":true,"rejectBracketedIp":false,"tarpitSeconds":0}}]"#,
            r#"{"version":1,"smtp":[{"rejectBareIp":true,"rejectBracketedIp":false,"tarpitSeconds":0}]}"#,
            r#"{"version":1,"smtp":{"greeting":[true,false,0,null]}}"#,
            r#"{"version":1,"smtp":{"greeting":[true,false,0,["edge"]]}}"#,
            r#"{"version":1,"smtp":null}"#,
            r#"{"version":1,"smtp":{"greeting":null}}"#,
        ] {
            assert!(GreetingPolicyConfig::parse(text).is_err(), "{text}");
        }

        let global = r#"{"version":1,"smtp":{"greeting":{"rejectBareIp":true,"rejectBracketedIp":false,"tarpitSeconds":0}}}"#;
        let config = GreetingPolicyConfig::parse(global).unwrap();
        assert!(config.applies_to("edge"));
        assert!(config.applies_to("submission"));

        for value in [
            "null",
            "true",
            "42",
            r#""edge""#,
            "{}",
            "[]",
            "[null]",
            "[1]",
            "[true]",
            "[{}]",
        ] {
            let text = global.replace(
                "\"tarpitSeconds\":0",
                &format!("\"tarpitSeconds\":0,\"listeners\":{value}"),
            );
            assert!(GreetingPolicyConfig::parse(&text).is_err(), "{text}");
        }
        let scoped = global.replace(
            "\"tarpitSeconds\":0",
            r#""tarpitSeconds":0,"listeners":["edge","relay"]"#,
        );
        let config = GreetingPolicyConfig::parse(&scoped).unwrap();
        assert!(config.applies_to("edge"));
        assert!(config.applies_to("relay"));
        assert!(!config.applies_to("submission"));
    }

    #[test]
    fn shape_check_does_not_hide_duplicates() {
        let greeting = r#"{"rejectBareIp":true,"rejectBracketedIp":false,"tarpitSeconds":0}"#;
        for text in [
            format!(r#"{{"version":1,"version":1,"smtp":{{"greeting":{greeting}}}}}"#),
            format!(r#"{{"version":1,"smtp":{{"greeting":{greeting}}},"smtp":{{"greeting":{greeting}}}}}"#),
            format!(r#"{{"version":1,"smtp":{{"greeting":{greeting},"greeting":{greeting}}}}}"#),
            r#"{"version":1,"smtp":{"greeting":{"rejectBareIp":true,"rejectBracketedIp":false,"tarpitSeconds":0,"listeners":null,"listeners":["edge"]}}}"#.to_string(),
            r#"{"version":1,"smtp":{"greeting":{"rejectBareIp":false,"rejectBareIp":true,"rejectBracketedIp":false,"tarpitSeconds":0}}}"#.to_string(),
        ] {
            assert!(
                GreetingPolicyConfig::parse(&text).unwrap_err().contains("duplicate field"),
                "{text}"
            );
        }
    }

    #[test]
    fn scope_is_exact_and_verified() {
        let text = DEFAULT
            .replace("\"rejectBareIp\": false", "\"rejectBareIp\": true")
            .replace(
                "\"tarpitSeconds\": 0",
                "\"tarpitSeconds\": 0, \"listeners\": [\"edge\"]",
            );
        let config = GreetingPolicyConfig::parse(&text).unwrap();
        assert!(config.applies_to("edge"));
        assert!(!config.applies_to("submission"));
        assert!(!config.applies_to("Edge"));
        let mut listeners = Listeners::default();
        assert!(config.validate_scope(&listeners).is_err());
        listeners.servers.push(Listener {
            id: "edge".into(),
            protocol: ServerProtocol::Lmtp,
            ..Default::default()
        });
        assert!(config.validate_scope(&listeners).is_err());
        listeners.servers[0].protocol = ServerProtocol::Smtp;
        assert!(config.validate_scope(&listeners).is_ok());
        for bad in ["[]", "[\"\"]", "[\" edge\"]", "[\"edge\",\"edge\"]"] {
            assert!(
                GreetingPolicyConfig::parse(&text.replace("[\"edge\"]", bad)).is_err(),
                "{bad}"
            );
        }
    }

    #[tokio::test]
    async fn sibling_file_bootstrap_normal_missing_and_malformed() {
        let dir = std::env::temp_dir().join(format!(
            "smtp-greet-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        tokio::fs::create_dir(&dir).await.unwrap();
        let config = dir.join("config.json");
        let extensions = dir.join(FILE_NAME);
        tokio::fs::write(&config, b"untouched").await.unwrap();
        assert_eq!(
            GreetingPolicyConfig::read(&config, true).await.unwrap(),
            GreetingPolicyConfig::default()
        );
        assert!(GreetingPolicyConfig::read(&config, false).await.is_err());
        tokio::fs::write(&extensions, DEFAULT).await.unwrap();
        assert_eq!(
            GreetingPolicyConfig::read(&config, false).await.unwrap(),
            GreetingPolicyConfig::default()
        );
        assert!(
            GreetingPolicyConfig::read(&extensions, false)
                .await
                .is_err()
        );
        tokio::fs::write(&extensions, "{").await.unwrap();
        assert!(GreetingPolicyConfig::read(&config, false).await.is_err());
        assert!(GreetingPolicyConfig::read(&config, true).await.is_err());
        tokio::fs::remove_file(&extensions).await.unwrap();
        assert!(GreetingPolicyConfig::read(&config, false).await.is_err());
        assert_eq!(tokio::fs::read(&config).await.unwrap(), b"untouched");
        tokio::fs::remove_dir_all(dir).await.unwrap();
    }
}
