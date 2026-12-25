// REQ: API-018, FLT-006 (ADR-324; GitHub issue #235) — the CSV of devices: its text, its columns,
// one spelling per address, which rows are one device, and each bound at its limit and past it.

use std::fmt::Write as _;

use super::*;

fn hidden(c: char) -> bool {
    matches!(c, '\u{202e}' | '\u{200b}')
}

fn read(text: &str) -> Result<Devices, CsvError> {
    parse(
        text,
        &Rules {
            hidden: &hidden,
            is_group: &|g| matches!(g, "default" | "kids" | "a|b"),
        },
    )
}

fn ok(text: &str) -> Devices {
    read(text).unwrap()
}

fn keys(d: &Device) -> Vec<String> {
    d.keys.iter().map(key_text).collect()
}

/// The one device of `text`, which has no error.
fn one(text: &str) -> Device {
    let out = ok(text);
    assert_eq!(out.devices.len(), 1, "{out:?}");
    let d = out.devices[0].clone();
    assert!(d.errors.is_empty(), "{:?}", d.errors);
    d
}

/// The errors of the one device of a two-column file with this value.
fn refused(column: &str, value: &str) -> String {
    let out = ok(&format!("name,{column}\nx,{value}\n"));
    assert_eq!(out.devices.len(), 1, "{out:?}");
    let errors = out.devices[0].errors.join("; ");
    assert!(!errors.is_empty(), "`{value}` was accepted");
    errors
}

fn unreadable(text: &str) -> String {
    match read(text) {
        Err(CsvError::Unreadable(why)) => why,
        other => panic!("{other:?}"),
    }
}

fn too_many(text: &str) -> String {
    match read(text) {
        Err(CsvError::TooMany(why)) => why,
        other => panic!("{other:?}"),
    }
}

#[test]
fn api_018_csv_reads_three_delimiters_a_bom_and_every_line_end() {
    for delimiter in [",", ";", "\t"] {
        for end in ["\n", "\r\n", "\r"] {
            let text = format!(
                "\u{feff}name{delimiter}ip{delimiter}group{end}tv{delimiter}10.0.0.2{delimiter}kids{end}"
            );
            let d = one(&text);
            assert_eq!(d.name, "tv", "{delimiter:?} {end:?}");
            assert_eq!(keys(&d), ["10.0.0.2"]);
            assert_eq!(d.groups, ["kids"]);
            assert_eq!(d.rows, [2], "{delimiter:?} {end:?}");
        }
    }
    let why = unreadable("name,ip;group\nx,10.0.0.1\n");
    assert!(
        why.contains("mixes delimiters") && why.contains("CSV"),
        "{why}"
    );
}

#[test]
fn api_018_csv_quoting() {
    let d = one("name,ip,note\n  \"Ann's \"\"big\"\" TV, den\"  ,\"10.0.0.2\",\"two\nlines\"\n");
    assert_eq!(d.name, "Ann's \"big\" TV, den");
    assert_eq!(keys(&d), ["10.0.0.2"]);
    // A quote inside an unquoted cell is a character.
    assert_eq!(one("name,ip\n12\" screen,10.0.0.2\n").name, "12\" screen");
    // The row after a quoted line break keeps its line number.
    let out = ok("name,ip,note\na,10.0.0.1,\"x\ny\"\nb,10.0.0.2,z\n");
    assert_eq!(out.devices[1].rows, [4]);
    // A line break inside a name is refused.
    let out = ok("name,ip\n\"a\nb\",10.0.0.1\n");
    assert!(
        out.devices[0].errors[0].contains("control or invisible"),
        "{out:?}"
    );
    assert_eq!(out.devices[0].name, "row 2");
    let why = unreadable("name,ip\nx,\"10.0.0.1\n");
    assert!(
        why.contains("line 2") && why.contains("never closed"),
        "{why}"
    );
    let why = unreadable("name,ip\n\"x\"y,10.0.0.1\n");
    assert!(
        why.contains("line 2") && why.contains("after the closing quote"),
        "{why}"
    );
}

#[test]
fn api_018_csv_comments_are_skipped_before_the_header_only() {
    let d = one("# exported today\n\n,,,\n#name,address\nname,ip\n,,,\n\n x , 10.0.0.1 \n");
    assert_eq!((d.name.as_str(), d.rows.clone()), ("x", vec![8]));
    // After the header a `#` is data: a device whose name starts with it does not vanish.
    let out = ok("name,ip\n#3 printer,10.0.0.1\n# a note\n");
    assert_eq!(out.devices[0].name, "#3 printer");
    assert_eq!(out.devices[0].errors, Vec::<String>::new());
    assert!(
        out.devices[1].errors[0].contains("cell count is 1"),
        "{out:?}"
    );
    // A quoted cell that starts with `#` is data too.
    assert_eq!(one("name,ip\n\"#x\",10.0.0.1\n").name, "#x");
}

#[test]
fn api_018_csv_a_header_skipped_as_a_comment_is_said() {
    // An index column named `#` makes the header row read as a comment.
    for text in ["#,name,ip\n1,x,10.6.0.1\n", "#,name,ip\n"] {
        let why = unreadable(text);
        assert!(
            why.contains("needs a header row") && why.contains("`#` above it are skipped"),
            "{why}"
        );
        assert!(why.chars().count() <= 160, "{why}");
    }
    // Without such a line the message says nothing of it.
    assert!(!unreadable("host,ip\nx,10.6.0.1\n").contains('#'));
}

#[test]
fn api_018_csv_columns_aliases_and_what_is_ignored() {
    let out = ok(
        "Host Name,IP Address,MAC_Address,gruop,Type,Address\nx,10.0.0.1,aa:bb:cc:00:00:01,kids,printer,12 Main St\n",
    );
    let d = &out.devices[0];
    assert!(d.errors.is_empty(), "{d:?}");
    assert_eq!(keys(d), ["10.0.0.1", "aa:bb:cc:00:00:01"]);
    assert_eq!((d.groups.len(), d.kind), (0, None), "`type` is not `kind`");
    // `address` is left alone beside `ip`, and listed with the typo.
    assert_eq!(out.ignored, ["gruop", "Type", "Address"]);
    // Alone, `address` is the address column.
    assert_eq!(keys(&one("device,address\nx,10.0.0.1\n")), ["10.0.0.1"]);
    // `name` wins over `hostname`, which is then ignored.
    let out = ok("hostname,name,device,match\nh,n,d,id:kids-pad\n");
    assert_eq!(out.devices[0].name, "n");
    assert_eq!(out.ignored, ["hostname", "device"]);
    for header in [
        "name,name,ip",
        "name,ip,group,groups",
        "name,ip,kind,Kind",
        "name,group",
        "ip,mac",
        "name",
        "",
    ] {
        assert!(
            unreadable(&format!("{header}\n")).contains("CSV"),
            "{header}"
        );
    }
}

#[test]
fn api_018_csv_a_short_or_long_row_is_refused_and_trailing_delimiters_are_not() {
    assert_eq!(one("name,ip\nx,10.0.0.1,,\n").name, "x");
    let out = ok("name,ip,group\nshort,10.0.0.1\nlong,10.0.0.2,,extra\n");
    assert!(
        out.devices[0].errors[0].starts_with("row 2: the row's cell count is 2"),
        "{out:?}"
    );
    assert!(
        out.devices[1].errors[0].starts_with("row 3: the row's cell count is 4"),
        "{out:?}"
    );
}

#[test]
fn api_018_csv_names() {
    // No name: left out and counted, never an error.
    let out = ok("name,ip\n,10.0.0.1\nx,10.0.0.2\n  ,\n");
    assert_eq!((out.devices.len(), out.nameless.clone()), (1, vec![2]));
    for bad in ["..", ".", "a\u{202e}b", "a\u{200b}b", "a\u{7}b"] {
        let out = ok(&format!("name,ip\n{bad},10.0.0.1\n"));
        assert_eq!(out.devices[0].name, "row 2", "{bad:?}");
        assert!(!out.devices[0].errors.is_empty(), "{bad:?}");
    }
    let at = "é".repeat(MAX_NAME);
    assert_eq!(one(&format!("name,ip\n{at},10.0.0.1\n")).name, at);
    let out = ok(&format!("name,ip\n{at}x,10.0.0.1\n"));
    assert!(out.devices[0].errors[0].contains("longer than 128"));
    for formula in ["=1+1", "+x", "-x", "@x"] {
        let d = one(&format!("name,ip\n{formula},10.0.0.1\n"));
        assert_eq!(d.name, formula, "stored as written");
        assert!(d.warnings[0].contains("formula"), "{d:?}");
    }
}

#[test]
fn api_018_csv_one_spelling_for_every_address() {
    for mac in [
        "AA:BB:CC:00:0D:01",
        "aa-bb-cc-00-0d-01",
        "aabb.cc00.0d01",
        "AABBCC000D01",
    ] {
        assert_eq!(
            keys(&one(&format!("name,mac\nx,{mac}\n"))),
            ["aa:bb:cc:00:0d:01"]
        );
        assert_eq!(
            keys(&one(&format!("name,match\nx,{mac}\n"))),
            ["aa:bb:cc:00:0d:01"]
        );
    }
    for (written, stored) in [
        ("2001:DB8:0:0:0:0:0:1", "2001:db8::1"),
        ("::ffff:10.0.0.7", "10.0.0.7"),
        ("10.0.0.7/32", "10.0.0.7"),
        ("2001:db8::7/128", "2001:db8::7"),
        ("10.1.2.0/24", "10.1.2.0/24"),
        ("2001:DB8:1::/64", "2001:db8:1::/64"),
    ] {
        assert_eq!(
            keys(&one(&format!("name,ip\nx,{written}\n"))),
            [stored],
            "{written}"
        );
    }
    assert_eq!(keys(&one("name,match\nx,id:Kids-Pad\n")), ["id:kids-pad"]);
    // Two spellings of one address in a row are one.
    assert_eq!(
        keys(&one("name,ip\nx,10.0.0.7|10.0.0.7/32\n")),
        ["10.0.0.7"]
    );
}

#[test]
fn api_018_csv_addresses_that_are_refused() {
    let host_bits = refused("ip", "192.168.1.5/24");
    assert!(
        host_bits.contains("bits set past /24") && host_bits.contains("`192.168.1.5`"),
        "{host_bits}"
    );
    for (value, why) in [
        ("0.0.0.0/0", "every address"),
        ("::/0", "every address"),
        ("fe80::1%eth0", "zone"),
        ("010.0.0.1", "leading zeros"),
        ("0.0.0.0", "unspecified"),
        ("::", "unspecified"),
        ("127.0.0.1", "loopback"),
        ("::1", "loopback"),
        ("224.0.0.1", "multicast"),
        ("ff02::1", "multicast"),
        ("255.255.255.255", "broadcast"),
        ("127.0.0.0/8", "loopback"),
        ("224.0.0.0/4", "multicast"),
        ("10.0.0.0/33", "prefix"),
        ("::ffff:10.0.0.0/120", "IPv4 network"),
        ("aa:bb:cc:00:00:01", "not an IP address"),
        ("printer.lan", "not an IP address"),
    ] {
        let got = refused("ip", value);
        assert!(got.contains(why), "{value}: {got}");
    }
    for (value, why) in [
        ("00:00:00:00:00:00", "device's MAC"),
        ("ff:ff:ff:ff:ff:ff", "device's MAC"),
        ("01:00:5e:00:00:01", "device's MAC"),
        ("aa:bb-cc:00:00:01", "not a MAC"),
        ("10.0.0.1", "not a MAC"),
    ] {
        let got = refused("mac", value);
        assert!(got.contains(why), "{value}: {got}");
    }
    assert!(refused("match", "tv").contains("not an IP, CIDR, MAC"));
    assert!(refused("match", "id:a_b").contains("client ID"));
    let randomised = one("name,mac\nx,02:00:00:00:00:01\n");
    assert!(
        randomised.warnings[0].contains("randomised"),
        "{randomised:?}"
    );
    for (wide, warned) in [
        ("10.0.0.0/15", true),
        ("10.0.0.0/16", false),
        ("2001:db8::/47", true),
        ("2001:db8::/48", false),
    ] {
        let d = one(&format!("name,ip\nx,{wide}\n"));
        assert_eq!(!d.warnings.is_empty(), warned, "{wide}: {d:?}");
    }
}

#[test]
fn api_018_csv_kind_and_groups() {
    let d = one("name,ip,kind,group\nx,10.0.0.1,TV,kids|default|kids\n");
    assert_eq!(d.kind, Some(DeviceClass::Tv));
    assert_eq!(d.groups, ["kids", "default"], "order kept, each once");
    // A cell that is exactly a group's name is that group, separators and all.
    assert_eq!(one("name,ip,group\nx,10.0.0.1,a|b\n").groups, ["a|b"]);
    assert!(refused("ip,kind", "10.0.0.1,toaster").contains("not a kind"));
    let nine = "g1|g2|g3|g4|g5|g6|g7|g8|g9";
    assert!(refused("ip,group", &format!("10.0.0.1,{nine}")).contains("more than 8 groups"));
    let d = one("name,ip,group\nx,10.0.0.1,g1|g2|g3|g4|g5|g6|g7|g8\n");
    assert_eq!(d.groups.len(), MAX_GROUPS);
}

#[test]
fn api_018_csv_rows_of_one_name_are_one_device() {
    // IPv4, IPv6 and MAC rows of one host.
    let d = one(
        "name,ip,mac,group,kind\nPad,10.0.0.1,,kids,\npad,2001:db8::1,,,tablet\npad.,,aa:bb:cc:00:00:01,kids,\n",
    );
    assert_eq!(d.name, "Pad");
    assert_eq!(keys(&d), ["10.0.0.1", "2001:db8::1", "aa:bb:cc:00:00:01"]);
    assert_eq!(
        (d.groups.clone(), d.kind),
        (vec!["kids".to_owned()], Some(DeviceClass::Tablet))
    );
    assert!(
        d.warnings
            .iter()
            .any(|w| w.starts_with("rows 2, 3, 4: one device")),
        "{d:?}"
    );
    assert!(
        d.warnings.iter().any(|w| w.contains("spelled differently")),
        "{d:?}"
    );
    for (what, rows) in [
        ("different MAC or IPv4", "x,10.0.0.1,,\nx,10.0.0.2,,"),
        (
            "different MAC or IPv4",
            "x,,aa:bb:cc:00:00:01,\nx,,aa:bb:cc:00:00:02,",
        ),
        ("different MAC or IPv4", "x,10.0.1.0/24,,\nx,10.0.0.2,,"),
        ("different groups", "x,10.0.0.1,,kids\nx,10.0.0.1,,default"),
        (
            "different groups",
            "x,10.0.0.1,,kids|default\nx,10.0.0.1,,default|kids",
        ),
    ] {
        let out = ok(&format!("name,ip,mac,group\n{rows}\n"));
        assert_eq!(out.devices.len(), 1, "{rows}");
        let errors = out.devices[0].errors.join("; ");
        assert!(
            errors.contains(what) && errors.starts_with("rows 2, 3:"),
            "{rows}: {errors}"
        );
    }
    let errors = ok("name,ip,kind\nx,10.0.0.1,tv\nx,10.0.0.1,phone\n").devices[0]
        .errors
        .join("; ");
    assert!(errors.contains("different kinds"), "{errors}");
    // A dual-homed host says so in one row: its other rows may repeat one of them.
    one(
        "name,ip,mac\nx,10.0.0.1|10.0.0.2,aa:bb:cc:00:00:01|aa:bb:cc:00:00:02\nx,10.0.0.2,aa:bb:cc:00:00:01\n",
    );
    // A device with any bad row is refused whole.
    let out = ok("name,ip\nx,10.0.0.1\nx,nonsense\n");
    assert!(out.devices[0].errors[0].starts_with("row 3:"), "{out:?}");
}

#[test]
fn api_018_csv_one_address_under_two_names_refuses_both() {
    let out = ok("name,ip\na,10.0.0.1\nb,::ffff:10.0.0.1\nc,10.0.0.2\n");
    assert_eq!(
        out.devices[0].errors,
        ["row 2: `10.0.0.1` is also given to another name (row 3)"]
    );
    assert_eq!(
        out.devices[1].errors,
        ["row 3: `10.0.0.1` is also given to another name (row 2)"]
    );
    assert_eq!(out.devices[2].errors, Vec::<String>::new());
}

#[test]
fn api_018_csv_a_long_list_of_rows_is_cut() {
    assert_eq!(rows_text(&[3]), "row 3");
    assert_eq!(rows_text(&[1, 2, 3, 4, 5]), "rows 1, 2, 3, 4, 5");
    assert_eq!(
        rows_text(&[1, 2, 3, 4, 5, 6, 7]),
        "rows 1, 2, 3, 4, 5 and 2 more"
    );
}

#[test]
fn api_018_csv_bounds() {
    // Size: a comment fills the file to the byte.
    let head = "name,ip\nx,10.0.0.1\n";
    let at = format!("#{}\n{head}", "a".repeat(MAX_BYTES - head.len() - 2));
    assert_eq!(at.len(), MAX_BYTES);
    assert_eq!(ok(&at).devices.len(), 1);
    assert!(unreadable(&format!("#{at}")).contains("split it"));
    // Rows.
    let rows = |n: usize| {
        let mut text = String::from("name,ip\n");
        for _ in 0..n {
            text.push_str(",10.0.0.1\n");
        }
        text
    };
    assert_eq!(ok(&rows(MAX_ROWS)).nameless.len(), MAX_ROWS);
    assert!(too_many(&rows(MAX_ROWS + 1)).contains("2000 rows"));
    // Devices.
    let devices = |n: usize| {
        let mut text = String::from("name,ip\n");
        for i in 0..n {
            let _ = writeln!(text, "d{i},10.1.{}.{}", i / 250, i % 250 + 1);
        }
        text
    };
    assert_eq!(ok(&devices(MAX_DEVICES)).devices.len(), MAX_DEVICES);
    assert!(too_many(&devices(MAX_DEVICES + 1)).contains("501 devices"));
    // Columns.
    let columns = |n: usize| {
        let extra = ",c".repeat(n - 2);
        format!("name,ip{extra}\nx,10.0.0.1{}\n", ",".repeat(n - 2))
    };
    assert_eq!(ok(&columns(MAX_COLUMNS)).devices.len(), 1);
    assert!(too_many(&columns(MAX_COLUMNS + 1)).contains("65 columns"));
    // A cell that is read.
    let cell = |n: usize| format!("name,ip\nx,10.0.0.1{}\n", "|".repeat(n - 8));
    one(&cell(MAX_CELL));
    assert!(ok(&cell(MAX_CELL + 1)).devices[0].errors[0].contains("longer than 2048"));
    // An ignored column is not bounded by the cell limit.
    one(&format!(
        "name,ip,note\nx,10.0.0.1,{}\n",
        "n".repeat(MAX_CELL * 2)
    ));
    // Addresses of one device.
    let addresses = |n: usize| {
        let list: Vec<String> = (0..n).map(|i| format!("10.0.0.{}", i + 1)).collect();
        format!("name,ip\nx,{}\n", list.join("|"))
    };
    assert_eq!(one(&addresses(MAX_ADDRESSES)).keys.len(), MAX_ADDRESSES);
    assert!(
        ok(&addresses(MAX_ADDRESSES + 1)).devices[0].errors[0].contains("more than 32 addresses")
    );
}

#[test]
fn api_018_csv_never_panics_on_odd_text() {
    for text in [
        "\"",
        "\"\"",
        ",",
        ";\t,",
        "\r",
        "\u{feff}",
        "name,ip\n\"",
        "name,ip\n\"\"\"",
        "#",
        "name,ip\r\n\r",
        "name,match\nx,id:\n",
        "name,ip\nx,/\n",
        "name,ip\nx,1.2.3.4/\n",
        "name,mac\nx,éééééé\n",
        "name,mac\nx,aa:bb:cc:dd:ee:é\n",
    ] {
        let _ = read(text);
    }
}

#[test]
fn flt_006_normalized_addresses_compare_as_the_node_identifies_them() {
    let key = |s: &str| normalized(MatchKey::parse(s).unwrap());
    assert_eq!(key("10.0.0.1/32"), key("10.0.0.1"));
    assert_eq!(key("::ffff:10.0.0.1"), key("10.0.0.1"));
    assert_eq!(key("2001:db8::1/128"), key("2001:db8::1"));
    assert_eq!(key("10.0.0.1/24"), key("10.0.0.2/24"));
    assert_eq!(key_text(&key("10.0.0.9/24")), "10.0.0.0/24");
    assert_eq!(key("AA-BB-CC-00-00-01"), key("aa:bb:cc:00:00:01"));
}
