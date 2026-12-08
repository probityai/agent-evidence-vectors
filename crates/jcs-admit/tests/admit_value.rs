//! `admit_value_with` hands back the tree admission ran on, and the bytes it
//! returns are exactly what `admit_with` returns, refusal for refusal.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use jcs_admit::{admit_value_with, admit_with, Error, Options, Value};

const INPUTS: &[&[u8]] = &[
    b"{}",
    b"[]",
    b"null",
    b"true",
    b"0",
    b"-0",
    b"1e30",
    b"9007199254740993",
    b"12345678901234567.5",
    b"\"a\\u0000b\"",
    br#"{"b":1,"a":[1.0,{"c":null}]}"#,
    br#" { "z" : "\u00e9" , "a" : [ ] } "#,
    br#"{"a":1,"a":2}"#,
    br#"{"a":1,"\u0061":2}"#,
    br#""\ud800""#,
    b"\"\xff\"",
    b"[[[[[[[[[[1]]]]]]]]]]",
    b"{} {}",
    b"",
    b"1.5",
    b"1e400",
];

fn profiles() -> Vec<Options> {
    vec![
        Options::rfc8785(),
        Options::ijson(),
        Options::rfc8785().integers_only(true).safe_integers(true),
        Options::rfc8785().max_depth(2),
        Options::rfc8785().max_bytes(Some(8)),
    ]
}

#[test]
fn bytes_and_refusals_match_admit_with() {
    for opts in profiles() {
        for input in INPUTS {
            let plain: Result<Vec<u8>, Error> = admit_with(input, &opts);
            let with_value = admit_value_with(input, &opts).map(|(_, bytes)| bytes);
            assert_eq!(
                with_value,
                plain,
                "{:?} under {opts:?}",
                String::from_utf8_lossy(input)
            );
        }
    }
}

#[test]
fn the_tree_is_the_parse() {
    let (value, canonical) = admit_value_with(
        br#"{"b":[true,"x\n"],"a":null,"c":-12}"#,
        &Options::rfc8785(),
    )
    .unwrap();
    assert_eq!(canonical, br#"{"a":null,"b":[true,"x\n"],"c":-12}"#);
    assert_eq!(
        value,
        Value::Object(vec![
            (
                "b".to_owned(),
                Value::Array(vec![Value::Bool(true), Value::Str("x\n".to_owned())])
            ),
            ("a".to_owned(), Value::Null),
            ("c".to_owned(), Value::Number("-12".to_owned())),
        ])
    );
}

#[test]
fn escaped_names_arrive_decoded() {
    let (value, _) = admit_value_with(br#"{"\u0061":1}"#, &Options::rfc8785()).unwrap();
    let Value::Object(members) = value else {
        panic!("not an object")
    };
    assert_eq!(
        members,
        vec![("a".to_owned(), Value::Number("1".to_owned()))]
    );
}
