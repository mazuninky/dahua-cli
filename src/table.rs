//! Parsers for the `key=value` text the CGI API answers with.

use std::collections::BTreeMap;

use indexmap::IndexMap;

/// One `key=value` answer, in the order the device sent it.
pub type Table = IndexMap<String, String>;

pub fn parse(text: &str) -> Table {
    text.lines()
        .filter_map(|line| line.trim().split_once('='))
        .map(|(k, v)| (k.trim().to_owned(), v.trim().to_owned()))
        .collect()
}

/// Collect `prefix[0].Field=…`, `prefix[1].Field=…` into one table per index.
pub fn parse_indexed(text: &str, prefix: &str) -> Vec<Table> {
    let mut rows: BTreeMap<usize, Table> = BTreeMap::new();
    for (key, value) in parse(text) {
        let Some((index, field)) = key
            .strip_prefix(prefix)
            .and_then(|rest| rest.strip_prefix('['))
            .and_then(|rest| rest.split_once("]."))
        else {
            continue;
        };
        if let Ok(index) = index.parse() {
            rows.entry(index)
                .or_default()
                .insert(field.to_owned(), value);
        }
    }
    rows.into_values().collect()
}

/// `table.Network.eth0.IPAddress` and `Network.eth0.IPAddress` are the same
/// key: reads carry the `table.` prefix, writes do not.
pub fn strip_table(key: &str) -> &str {
    key.strip_prefix("table.").unwrap_or(key)
}

/// The config section a key belongs to: `T2UServer[0].Enable` → `T2UServer`.
pub fn section_of(key: &str) -> &str {
    let key = strip_table(key);
    key.split(['.', '[']).next().unwrap_or(key)
}

/// Find `field` directly under `section`, whether the firmware serves the
/// section as `Section.Field` or as `Section[0].Field`. Returns the key as it
/// has to be written.
pub fn find_field<'a>(table: &'a Table, section: &str, field: &str) -> Option<(&'a str, &'a str)> {
    table.iter().find_map(|(key, value)| {
        let key = strip_table(key);
        let rest = key.strip_prefix(section)?;
        let rest = match rest.strip_prefix('[') {
            Some(indexed) => {
                let (index, rest) = indexed.split_once(']')?;
                index.parse::<usize>().ok()?;
                rest
            }
            None => rest,
        };
        (rest.strip_prefix('.')? == field).then_some((key, value.as_str()))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_keeps_equals_signs_in_values_and_skips_other_lines() {
        let t = parse("a=1\r\nnoise\r\nb = x=y \r\n");
        assert_eq!(t.len(), 2);
        assert_eq!(t["a"], "1");
        assert_eq!(t["b"], "x=y");
    }

    #[test]
    fn parse_indexed_groups_by_index_and_keeps_nested_fields() {
        let rows = parse_indexed(
            "found=2\r\nitems[1].Type=B\r\nitems[0].Type=A\r\nitems[0].Detail.Address=10.0.0.1\r\n",
            "items",
        );
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["Type"], "A");
        assert_eq!(rows[0]["Detail.Address"], "10.0.0.1");
        assert_eq!(rows[1]["Type"], "B");
    }

    #[test]
    fn section_of_handles_indexes_and_the_table_prefix() {
        assert_eq!(section_of("T2UServer[0].Enable"), "T2UServer");
        assert_eq!(section_of("table.Network.eth0.IPAddress"), "Network");
    }

    #[test]
    fn find_field_accepts_both_key_shapes() {
        let plain = parse("table.T2UServer.Enable=true\n");
        assert_eq!(
            find_field(&plain, "T2UServer", "Enable"),
            Some(("T2UServer.Enable", "true"))
        );
        let indexed = parse("table.T2UServer[0].Enable=true\n");
        assert_eq!(
            find_field(&indexed, "T2UServer", "Enable"),
            Some(("T2UServer[0].Enable", "true"))
        );
    }

    #[test]
    fn find_field_ignores_deeper_keys_and_other_sections() {
        let t = parse("table.UPnP.MapTable[0].Enable=true\ntable.UPnPx.Enable=true\n");
        assert_eq!(find_field(&t, "UPnP", "Enable"), None);
    }
}
