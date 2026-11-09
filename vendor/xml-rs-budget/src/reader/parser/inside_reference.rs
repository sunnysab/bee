use super::{PullParser, Result, State};
use crate::common::{is_name_char, is_name_start_char, is_whitespace_char};
use crate::reader::error::SyntaxError;
use crate::reader::lexer::Token;
use std::char;

impl PullParser {
    pub fn inside_reference(&mut self, t: Token) -> Option<Result> {
        match t {
            Token::Character(c)
                if !self.data.ref_data.is_empty() && is_name_char(c)
                    || self.data.ref_data.is_empty() && (is_name_start_char(c) || c == '#') =>
            {
                self.data.ref_data.push(c);
                None
            }

            Token::ReferenceEnd => {
                let name = self.data.take_ref_data();
                if name.is_empty() {
                    return Some(self.error(SyntaxError::EmptyEntity));
                }

                let c = match &*name {
                    "lt" => Some('<'),
                    "gt" => Some('>'),
                    "amp" => Some('&'),
                    "apos" => Some('\''),
                    "quot" => Some('"'),
                    _ if name.starts_with('#') => match self.numeric_reference_from_str(&name[1..])
                    {
                        Ok(c) => Some(c),
                        Err(e) => return Some(self.error(e)),
                    },
                    _ => None,
                };
                if let Some(c) = c {
                    self.buf.push(c);
                } else if let Some(v) = self.config.c.extra_entities.get(&name) {
                    let Some(remaining) = self.entity_expansion_remaining.checked_sub(v.len())
                    else {
                        return Some(self.error(SyntaxError::EntityTooBig));
                    };
                    self.entity_expansion_remaining = remaining;
                    self.buf.push_str(v);
                } else if let Some(v) = self.entities.get(&name) {
                    let Some(remaining) = self.entity_expansion_remaining.checked_sub(v.len())
                    else {
                        return Some(self.error(SyntaxError::EntityTooBig));
                    };
                    self.entity_expansion_remaining = remaining;
                    if self.state_after_reference == State::OutsideTag {
                        // an entity can expand to *elements*, so outside of a tag it needs a full reparse
                        if let Err(e) = self.lexer.reparse(v) {
                            return Some(Err(e));
                        }
                    } else {
                        // however, inside attributes it's not allowed to affect attribute quoting,
                        // so it can't be fed to the lexer
                        self.buf.push_str(v);
                    }
                } else {
                    return Some(self.error(SyntaxError::UnexpectedEntity(name.into())));
                }
                let prev_st = self.state_after_reference;
                if prev_st == State::OutsideTag
                    && !is_whitespace_char(self.buf.chars().last().unwrap_or('\0'))
                {
                    self.inside_whitespace = false;
                }
                self.into_state_continue(prev_st)
            }

            _ => Some(self.error(SyntaxError::UnexpectedTokenInEntity(t))),
        }
    }

    pub(crate) fn numeric_reference_from_str(
        &self,
        num_str: &str,
    ) -> std::result::Result<char, SyntaxError> {
        let val = if let Some(hex) = num_str.strip_prefix('x') {
            u32::from_str_radix(hex, 16)
                .map_err(move |_| SyntaxError::InvalidNumericEntity(num_str.into()))?
        } else {
            num_str
                .parse::<u32>()
                .map_err(move |_| SyntaxError::InvalidNumericEntity(num_str.into()))?
        };
        match char::from_u32(val) {
            Some(c) if self.is_valid_xml_char(c) => Ok(c),
            Some(_) if self.config.c.replace_unknown_entity_references => Ok('\u{fffd}'),
            None if self.config.c.replace_unknown_entity_references => Ok('\u{fffd}'),
            _ => Err(SyntaxError::InvalidCharacterEntity(val)),
        }
    }
}

#[cfg(test)]
mod budget_tests {
    use crate::reader::error::{ErrorKind, SyntaxError};
    use crate::reader::{ParserConfig, ParserConfig2, XmlEvent};

    #[test]
    fn cumulative_replacements_are_charged_before_namespace_events() {
        let input =
            r#"<!DOCTYPE r [<!ENTITY x "abcd">]><r xmlns:a="&x;" xmlns:b="&x;" xmlns:c="&x;"/>"#;
        let mut starts = 0;
        let mut errors = 0;
        for event in ParserConfig2::default()
            .max_entity_expansion_length(8)
            .create_reader(input.as_bytes())
        {
            match event {
                Ok(XmlEvent::StartElement { .. }) => starts += 1,
                Err(_) => errors += 1,
                _ => {}
            }
        }
        assert_eq!(starts, 0);
        assert_eq!(errors, 1);
    }

    #[test]
    fn cumulative_replacements_cover_text_and_configured_entities() {
        let input = r#"<!DOCTYPE r [<!ENTITY x "abcd">]><r a="&x;">&x;&x;</r>"#;
        assert!(ParserConfig2::default()
            .max_entity_expansion_length(8)
            .create_reader(input.as_bytes())
            .into_iter()
            .any(|event| event.is_err()));
        let input = br#"<r a="&x;">&x;&x;</r>"#;
        assert!(ParserConfig::default()
            .add_entity("x", "abcd")
            .max_entity_expansion_length(8)
            .create_reader(input.as_slice())
            .into_iter()
            .any(|event| event.is_err()));
    }

    #[test]
    fn parameter_entities_share_the_same_cumulative_budget() {
        let input = r#"<!DOCTYPE r [<!ENTITY % x "abcd"><!ENTITY y "%x;%x;%x;">]><r/>"#;
        assert!(ParserConfig2::default()
            .max_entity_expansion_length(8)
            .create_reader(input.as_bytes())
            .into_iter()
            .any(|event| event.is_err()));
        let input = r#"<!DOCTYPE r [<!ENTITY % x "<!ENTITY y 'abcd'>">%x;]><r/>"#;
        assert!(ParserConfig2::default()
            .max_entity_expansion_length(8)
            .create_reader(input.as_bytes())
            .into_iter()
            .any(|event| event.is_err()));
    }

    #[test]
    fn decoded_attribute_limits_include_references_and_namespace_declarations() {
        let expected: std::borrow::Cow<'static, str> =
            SyntaxError::ExceededConfiguredLimit.to_cow();
        for name in ["a", "xmlns:p", "xmlns"] {
            for value in [
                "aaa",
                "&#65;&#65;&#65;",
                "&amp;&amp;&amp;",
                "界",
                "&x;",
                "&y;",
            ] {
                let input = format!(r#"<!DOCTYPE r [<!ENTITY x "aaa">]><r {name}="{value}"/>"#);
                let config = ParserConfig::default()
                    .add_entity("y", "aaa")
                    .max_entity_expansion_length(64);
                assert!(
                    config
                        .clone()
                        .max_attribute_length(3)
                        .create_reader(input.as_bytes())
                        .into_iter()
                        .all(|event| event.is_ok()),
                    "the exact decoded-byte limit must accept {input}"
                );
                let error = config
                    .max_attribute_length(2)
                    .create_reader(input.as_bytes())
                    .into_iter()
                    .find_map(std::result::Result::err)
                    .expect("an oversized decoded attribute must be rejected");
                assert!(
                    matches!(error.kind(), ErrorKind::Syntax(message) if message == &expected),
                    "{input}: {error}"
                );
            }
        }
    }

    #[test]
    fn distinct_nested_and_utf8_replacements_have_exact_byte_budgets() {
        let expected: std::borrow::Cow<'static, str> = SyntaxError::EntityTooBig.to_cow();
        for (input, config, budget) in [
            (
                r#"<!DOCTYPE r [<!ENTITY x "ab">]><r>&x;&y;&x;&y;</r>"#,
                ParserConfig::default().add_entity("y", "cde").into(),
                10,
            ),
            (
                r#"<!DOCTYPE r [<!ENTITY x "abcd"><!ENTITY y "&#38;x;"><!ENTITY z "&#38;y;">]><r>&z;</r>"#,
                ParserConfig2::default(),
                10,
            ),
            (
                r#"<!DOCTYPE r [<!ENTITY % p "é"><!ENTITY x "%p;">]><r>&x;</r>"#,
                ParserConfig2::default(),
                4,
            ),
            (
                r#"<!DOCTYPE r [<!ENTITY % p "<!ENTITY x 'abcd'>">%p;]><r>&x;</r>"#,
                ParserConfig2::default(),
                22,
            ),
            (
                r#"<!DOCTYPE r [<!ENTITY x "é">]><r>&x;&y;&x;&y;</r>"#,
                ParserConfig::default().add_entity("y", "😀").into(),
                12,
            ),
        ] {
            let events = config
                .clone()
                .max_entity_expansion_length(budget)
                .create_reader(input.as_bytes())
                .into_iter()
                .collect::<std::result::Result<Vec<_>, _>>();
            assert!(
                events.is_ok(),
                "budget {budget} should accept {input}: {events:?}"
            );

            let error = config
                .max_entity_expansion_length(budget - 1)
                .create_reader(input.as_bytes())
                .into_iter()
                .collect::<std::result::Result<Vec<_>, _>>()
                .expect_err("a one-byte-short budget must reject the replacements");
            assert!(
                matches!(error.kind(), ErrorKind::Syntax(message) if message == &expected),
                "{input}: {error}"
            );
        }
    }

    #[test]
    fn exact_budget_is_per_reader_and_standard_escapes_do_not_spend_it() {
        let input = r#"<!DOCTYPE r [<!ENTITY x "abcd">]><r a="&x;">&x;&amp;&#65;</r>"#;
        for _ in 0..2 {
            assert!(ParserConfig2::default()
                .max_entity_expansion_length(8)
                .create_reader(input.as_bytes())
                .into_iter()
                .all(|event| event.is_ok()));
        }
    }
}
