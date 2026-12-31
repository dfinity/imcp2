//! Golden encodings, the evolution rules, and reply-size limits.

use std::fmt::Debug;

use candid::{CandidType, Decode, Encode};
use serde::de::DeserializeOwned;
use serde::Deserialize;

use super::*;

/// Compares `bytes` with the `pinned` hex. Mismatches are collected so that one
/// run prints every value to re-pin.
fn compare(name: &str, bytes: &[u8], pinned: &str, mismatches: &mut Vec<String>) {
    let actual = hex::encode(bytes);
    if actual != pinned {
        mismatches.push(format!("{name}:\n{actual}"));
    }
}

/// Encodes `value`, compares the bytes with `pinned`, and decodes them back.
fn golden<T>(name: &str, value: &T, pinned: &str, mismatches: &mut Vec<String>)
where
    T: CandidType + DeserializeOwned + PartialEq + Debug,
{
    let bytes = Encode!(value).expect("encodes");
    compare(name, &bytes, pinned, mismatches);
    let back = Decode!(&bytes, T).expect("decodes its own encoding");
    assert_eq!(&back, value, "{name}: round trip");
}

/// The exact bytes of every request and reply. A change here changes what goes
/// over the wire: confirm it is compatible (see the crate's evolution rules)
/// before re-pinning.
#[test]
fn golden_wire_bytes() {
    let mut m = Vec::new();

    // Install argument.
    golden(
        "InstallArg::Init",
        &InstallArg::Init(config_patch()),
        "4449444c076b02fcb88b840301b0ced18403026e026c08cefdf9cb0303e6d6f9bd0404e5bbd9e104039bbdbff90505e8f7fd940704d2d087850b0398998bf60c03abd9a9ed0f036e786e796e066d6801000101000000100000000001e80300000110270000000000000102011d0101010101010101010101010101010101010101010101010101010101011d0202020202020202020202020202020202020202020202020202020202011e0000000190d00300000000000120a107000000000001803a090000000000",
        &mut m,
    );
    golden(
        "InstallArg::Upgrade(None)",
        &InstallArg::Upgrade(None),
        "4449444c076b02fcb88b840301b0ced18403026e026c08cefdf9cb0303e6d6f9bd0404e5bbd9e104039bbdbff90505e8f7fd940704d2d087850b0398998bf60c03abd9a9ed0f036e786e796e066d6801000000",
        &mut m,
    );
    golden(
        "InstallArg::Upgrade(Some)",
        &InstallArg::Upgrade(Some(config_patch())),
        "4449444c076b02fcb88b840301b0ced18403026e026c08cefdf9cb0303e6d6f9bd0404e5bbd9e104039bbdbff90505e8f7fd940704d2d087850b0398998bf60c03abd9a9ed0f036e786e796e066d680100000101000000100000000001e80300000110270000000000000102011d0101010101010101010101010101010101010101010101010101010101011d0202020202020202020202020202020202020202020202020202020202011e0000000190d00300000000000120a107000000000001803a090000000000",
        &mut m,
    );

    // put_session
    let put = PutSessionArg {
        key: key(1),
        op_id: id(0x11),
        grant_expires_at: 1_702_592_000,
        sealed: record().sealed,
        code_lock: id(0x22),
    };
    golden(
        "PutSessionArg",
        &put,
        "4449444c026c059f93c60201f9f6aa9e03019ca7cc970601e181d68b0b78fdc6c6db0f016d7b010020a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a001010101010101010101010101010101101111111111111111111111111111111106010002c0ffee007e7b65000000001022222222222222222222222222222222",
        &mut m,
    );
    golden(
        "PutSessionResult::Ok",
        &PutSessionResult::Ok(record()),
        "4449444c076b02bc8a0101c5fed201046c089f93c602029fb7de0278f9f6aa9e03029ca7cc970602aaacd9d00678ea9187de0803e181d68b0b78a3ade4df0e786d7b6e786c038a8ac1f7090587afebf709789797e0fb0d716e066b07cdd4d4aa037fd4b4c59a097ff4f6d8a2097ff4b895a40b7f9dada9e10b7fb99b82810e7f89e3b3e50f7f01000020a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a00101010101010101010101010101010100f22f60ff9c9717101111111111111111111111111111111106010002c0ffee00f15365000000000105f1536500000000007e7b65000000002cf2536500000000",
        &mut m,
    );
    golden(
        "PutSessionResult::Err",
        &PutSessionResult::Err(PutSessionError::of(PutSessionErrorCase::CapacityExceeded)),
        "4449444c076b02bc8a0101c5fed201046c089f93c602029fb7de0278f9f6aa9e03029ca7cc970602aaacd9d00678ea9187de0803e181d68b0b78a3ade4df0e786d7b6e786c038a8ac1f7090587afebf709789797e0fb0d716e066b07cdd4d4aa037fd4b4c59a097ff4f6d8a2097ff4b895a40b7f9dada9e10b7fb99b82810e7f89e3b3e50f7f01000101000d00000000000000207468652073657373696f6e2073746f7265206973206174206361706163697479",
        &mut m,
    );

    // consume_code
    let consume = ConsumeCodeArg { key: key(1), exchange_id: id(0x33), code_proof: id(0x44) };
    golden(
        "ConsumeCodeArg",
        &consume,
        "4449444c026c039f93c60201b7cfdbc50101b2fdf1bc05016d7b010020a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a00101010101010101010101010101010110333333333333333333333333333333331044444444444444444444444444444444",
        &mut m,
    );
    golden(
        "ConsumeCodeResult::Ok",
        &ConsumeCodeResult::Ok(record()),
        "4449444c076b02bc8a0101c5fed201046c089f93c602029fb7de0278f9f6aa9e03029ca7cc970602aaacd9d00678ea9187de0803e181d68b0b78a3ade4df0e786d7b6e786c038a8ac1f7090587afebf709789797e0fb0d716e066b07d8bbbe237fc0fdead5017fcfa0def2067fd4b4c59a097ff4b895a40b7f9fadc3c00d7fb99b82810e7f01000020a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a00101010101010101010101010101010100f22f60ff9c9717101111111111111111111111111111111106010002c0ffee00f15365000000000105f1536500000000007e7b65000000002cf2536500000000",
        &mut m,
    );
    golden(
        "ConsumeCodeResult::Err",
        &ConsumeCodeResult::Err(ConsumeCodeError::of(ConsumeCodeErrorCase::BadProof)),
        "4449444c076b02bc8a0101c5fed201046c089f93c602029fb7de0278f9f6aa9e03029ca7cc970602aaacd9d00678ea9187de0803e181d68b0b78a3ade4df0e786d7b6e786c038a8ac1f7090587afebf709789797e0fb0d716e066b07d8bbbe237fc0fdead5017fcfa0def2067fd4b4c59a097ff4b895a40b7f9fadc3c00d7fb99b82810e7f010001010515000000000000002b74686520617574686f72697a6174696f6e20636f64652070726f6f6620646f6573206e6f74206d61746368",
        &mut m,
    );

    // touch_sessions
    let touches = TouchSessionsArg {
        touches: vec![
            Touch { key: key(1), last_active_at: 1_700_000_300 },
            Touch { key: key(3), last_active_at: 1_700_000_600 },
        ],
    };
    golden(
        "touch_sessions argument",
        &touches,
        "4449444c046c01edbbe0c70d016d026c029f93c60203a3ade4df0e786d7b01000220a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0010101010101010101010101010101012cf253650000000020a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a00303030303030303030303030303030358f3536500000000",
        &mut m,
    );
    golden(
        "TouchResult::Ok",
        &TouchResult::Ok(TouchOk { updated: 1, unknown: vec![key(3)] }),
        "4449444c076b02bc8a0101c5fed201046c02bb84bfee09798ac7ec8b0e026d036d7b6c038a8ac1f7090587afebf709789797e0fb0d716e066b03d4b4c59a097ff4b895a40b7f9dada9e10b7f010000010000000120a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a003030303030303030303030303030303",
        &mut m,
    );
    golden(
        "TouchResult::Err",
        &TouchResult::Err(CommonError::of(CommonErrorCase::Unauthorized)),
        "4449444c076b02bc8a0101c5fed201046c02bb84bfee09798ac7ec8b0e026d036d7b6c038a8ac1f7090587afebf709789797e0fb0d716e066b03d4b4c59a097ff4b895a40b7f9dada9e10b7f01000101000100000000000000307468652063616c6c6572206973206e6f7420617574686f72697a656420746f2063616c6c2074686973206d6574686f64",
        &mut m,
    );

    // get_sessions
    golden(
        "get_sessions argument",
        &GetSessionsArg { keys: vec![key(1), key(2), key(3)] },
        "4449444c036c01f4c39bb804016d026d7b01000320a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a00101010101010101010101010101010120a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a00202020202020202020202020202020220a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a003030303030303030303030303030303",
        &mut m,
    );
    golden(
        "GetSessionsResult::Ok",
        &GetSessionsResult::Ok(GetSessionsOk {
            items: vec![Lookup::Live(record()), Lookup::Deleted(tombstone()), Lookup::Absent],
            epoch: 2,
            now_ns: 1_700_000_900_000_000_000,
        }),
        "4449444c0b6b02bc8a0101c5fed201086c038edeb39d0378c99ad48e077880d8b2900c026d036b038c96b1940304d9b59fb60b7fb99b82810e076c089f93c602059fb7de0278f9f6aa9e03059ca7cc970605aaacd9d00678ea9187de0806e181d68b0b78a3ade4df0e786d7b6e786c059f93c602059fb7de0278d9e5d5d60a78e181d68b0b78c49ff4e40f716c038a8ac1f7090987afebf709789797e0fb0d716e0a6b03d4b4c59a097ff4b895a40b7f9dada9e10b7f010000002858c2cf9d97170200000000000000030020a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a00101010101010101010101010101010100f22f60ff9c9717101111111111111111111111111111111106010002c0ffee00f15365000000000105f1536500000000007e7b65000000002cf25365000000000220a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a002020202020202020202020202020202002858c2cf9d971784f4536500000000007e7b65000000000469646c6501",
        &mut m,
    );
    golden(
        "GetSessionsResult::Err",
        &GetSessionsResult::Err(CommonError::invalid_argument("too many keys")),
        "4449444c0b6b02bc8a0101c5fed201086c038edeb39d0378c99ad48e077880d8b2900c026d036b038c96b1940304d9b59fb60b7fb99b82810e076c089f93c602059fb7de0278f9f6aa9e03059ca7cc970605aaacd9d00678ea9187de0806e181d68b0b78a3ade4df0e786d7b6e786c059f93c602059fb7de0278d9e5d5d60a78e181d68b0b78c49ff4e40f716c038a8ac1f7090987afebf709789797e0fb0d716e0a6b03d4b4c59a097ff4b895a40b7f9dada9e10b7f010001010102000000000000001f696e76616c696420617267756d656e743a20746f6f206d616e79206b657973",
        &mut m,
    );

    // list_changes
    golden(
        "ListChangesArg",
        &ListChangesArg { after: 42, limit: Some(MAX_PAGE_LIMIT) },
        "4449444c026c029ccc89ed0178bbbe84a807016e7901002a0000000000000001e8030000",
        &mut m,
    );
    golden(
        "ListChangesResult::Ok",
        &ListChangesResult::Ok(ChangesPage {
            changes: vec![Change::Live(record()), Change::Deleted(tombstone())],
            complete: true,
            next_after: 1_700_000_900_000_000_000,
            head: 1_700_000_900_000_000_000,
            epoch: 2,
            now_ns: 1_700_000_950_000_000_000,
            idle_timeout_secs: 604_800,
            idle_floor_at: 1_699_000_000,
            key_checks_version: 3,
        }),
        "4449444c0b6b02bc8a0101c5fed201086c09a4c8eb38788edeb39d0378a0d2aca80478c99ad48e0778b981a0fe077e90d59bd10978919da2cb0b7883e2b2e60c02abd9a9ed0f786d036b028c96b1940304b99b82810e076c089f93c602059fb7de0278f9f6aa9e03059ca7cc970605aaacd9d00678ea9187de0806e181d68b0b78a3ade4df0e786d7b6e786c059f93c602059fb7de0278d9e5d5d60a78e181d68b0b78c49ff4e40f716c038a8ac1f7090987afebf709789797e0fb0d716e0a6b03d4b4c59a097ff4b895a40b7f9dada9e10b7f0100000300000000000000009c9366db9d9717002858c2cf9d9717020000000000000001002858c2cf9d9717c0ae446500000000020020a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a00101010101010101010101010101010100f22f60ff9c9717101111111111111111111111111111111106010002c0ffee00f15365000000000105f1536500000000007e7b65000000002cf25365000000000120a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a002020202020202020202020202020202002858c2cf9d971784f4536500000000007e7b65000000000469646c65803a090000000000",
        &mut m,
    );
    golden(
        "ListChangesResult::Err",
        &ListChangesResult::Err(CommonError::invalid_argument("after")),
        "4449444c0b6b02bc8a0101c5fed201086c09a4c8eb38788edeb39d0378a0d2aca80478c99ad48e0778b981a0fe077e90d59bd10978919da2cb0b7883e2b2e60c02abd9a9ed0f786d036b028c96b1940304b99b82810e076c089f93c602059fb7de0278f9f6aa9e03059ca7cc970605aaacd9d00678ea9187de0806e181d68b0b78a3ade4df0e786d7b6e786c059f93c602059fb7de0278d9e5d5d60a78e181d68b0b78c49ff4e40f716c038a8ac1f7090987afebf709789797e0fb0d716e0a6b03d4b4c59a097ff4b895a40b7f9dada9e10b7f0100010101020000000000000017696e76616c696420617267756d656e743a206166746572",
        &mut m,
    );

    // get_key_checks, admin_set_key_check, admin_retire_kid
    golden(
        "KeyChecksResult::Ok",
        &KeyChecksResult::Ok(key_checks()),
        "4449444c086b02bc8a0101c5fed201056c048edeb39d037898cec7e70778abadbcd00b02e9bccfb60f046d036c02869ac6027bc8b1daad04046d7b6c038a8ac1f7090687afebf709789797e0fb0d716e076b03d4b4c59a097ff4b895a40b7f9dada9e10b7f01000000002a36fe9c97170300000000000000020110313131313131313131313131313131310210323232323232323232323232323232320101",
        &mut m,
    );
    golden(
        "KeyChecksResult::Err",
        &KeyChecksResult::Err(CommonError::of(CommonErrorCase::Unauthorized)),
        "4449444c086b02bc8a0101c5fed201056c048edeb39d037898cec7e70778abadbcd00b02e9bccfb60f046d036c02869ac6027bc8b1daad04046d7b6c038a8ac1f7090687afebf709789797e0fb0d716e076b03d4b4c59a097ff4b895a40b7f9dada9e10b7f01000101000100000000000000307468652063616c6c6572206973206e6f7420617574686f72697a656420746f2063616c6c2074686973206d6574686f64",
        &mut m,
    );
    golden(
        "admin_retire_kid argument",
        &RetireKidArg { kid: 1 },
        "4449444c016c01869ac6027b010001",
        &mut m,
    );

    // get_status
    golden(
        "StatusResult::Ok",
        &StatusResult::Ok(status()),
        "4449444c186b02bc8a0101c5fed201156c14c487ee1b71b1a9c55178989f8fc90178f9a2e5da0102ea8ece8a03058edeb39d0378a0d2aca8047888cb86a30506c99ad48e077898cec7e70771a9a1c7bc0808f7dbfd88090fdda8f18b0978c392f7c6097d919da2cb0b78c2adc9be0c108bc1f2cd0c129080f48a0d78939adf970d05fedbd4ea0e786d036c03dda8f18b09789bd5b7bf0e04fedbd4ea0e786d7b6e786d076c05a9c5d18c0278cedcfb9104789bbdbff9057ea896c0b20a788ba9a1b70b686e096c0582e1b793047ef0bd82b30678d9b78c8c0778b8bfd4a9080af1808f960f786c05869ac6020bedb1c9ce040cb2cdd9d0060de1c492820e0d9bd5b7bf0e0e6b028a80017bcce5c6017f6b028a800168cce5c6017f6b028a800178cce5c6017f6b028a800104cce5c6017f6c0cc981abc60178a9c5d18c0278a5bfa9ab0278a8a8bfe70478e4a1a9b80678d4d5c2eb0678dc85e4d70978c89fd6ee0978a896c0b20a78bbbf9eed0a05b89ffdfb0e05c8bce19a0f056c08cefdf9cb0305e6d6f9bd0479e5bbd9e104059bbdbff90511e8f7fd940779d2d087850b7898998bf60c78abd9a9ed0f786d686c048edeb39d037898cec7e70778abadbcd00b13e9bccfb60f046d146c02869ac6027bc8b1daad04046c038a8ac1f7091687afebf709789797e0fb0d716e176b03d4b4c59a097ff4b895a40b7f9dada9e10b7f010000076630663039386300000020000000000f0000000000000001d20400000000000010a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a03800000000000000012a00000000000000002858c2cf9d9717002858c2cf9d971701200300000000000052f4536500000000011603000000000000011d0101010101010101010101010101010101010101010101010101010101020000000000000005302e372e300100a00f0000000000000c00000000000000000100011d03030303030303030303030303030303030303030303030303030303030000f153650000000000805abb64000000000010a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a000f1536500000000070000000000000001000000000000000400000000000000060000000000000005000000000000000300000000000000090000000000000008000000000000000200000000000000010a00000000000000010c00000000000000010b00000000000000d204000000000000f2dfb89ea7e702c0ae446500000000010000001000000000e803000001102700000000000002011d0101010101010101010101010101010101010101010101010101010101011d02020202020202020202020202020202020202020202020202020202021e00000090d003000000000020a1070000000000803a09000000000000002a36fe9c9717030000000000000002011031313131313131313131313131313131021032323232323232323232323232323232010170f45365000000000100001000000000003800000000000000",
        &mut m,
    );
    golden(
        "StatusResult::Err",
        &StatusResult::Err(CommonError::of(CommonErrorCase::Unauthorized)),
        "4449444c186b02bc8a0101c5fed201156c14c487ee1b71b1a9c55178989f8fc90178f9a2e5da0102ea8ece8a03058edeb39d0378a0d2aca8047888cb86a30506c99ad48e077898cec7e70771a9a1c7bc0808f7dbfd88090fdda8f18b0978c392f7c6097d919da2cb0b78c2adc9be0c108bc1f2cd0c129080f48a0d78939adf970d05fedbd4ea0e786d036c03dda8f18b09789bd5b7bf0e04fedbd4ea0e786d7b6e786d076c05a9c5d18c0278cedcfb9104789bbdbff9057ea896c0b20a788ba9a1b70b686e096c0582e1b793047ef0bd82b30678d9b78c8c0778b8bfd4a9080af1808f960f786c05869ac6020bedb1c9ce040cb2cdd9d0060de1c492820e0d9bd5b7bf0e0e6b028a80017bcce5c6017f6b028a800168cce5c6017f6b028a800178cce5c6017f6b028a800104cce5c6017f6c0cc981abc60178a9c5d18c0278a5bfa9ab0278a8a8bfe70478e4a1a9b80678d4d5c2eb0678dc85e4d70978c89fd6ee0978a896c0b20a78bbbf9eed0a05b89ffdfb0e05c8bce19a0f056c08cefdf9cb0305e6d6f9bd0479e5bbd9e104059bbdbff90511e8f7fd940779d2d087850b7898998bf60c78abd9a9ed0f786d686c048edeb39d037898cec7e70778abadbcd00b13e9bccfb60f046d146c02869ac6027bc8b1daad04046c038a8ac1f7091687afebf709789797e0fb0d716e176b03d4b4c59a097ff4b895a40b7f9dada9e10b7f01000101000100000000000000307468652063616c6c6572206973206e6f7420617574686f72697a656420746f2063616c6c2074686973206d6574686f64",
        &mut m,
    );

    // admin_update_config
    golden(
        "ConfigPatch",
        &config_patch(),
        "4449444c056c08cefdf9cb0301e6d6f9bd0402e5bbd9e104019bbdbff90503e8f7fd940702d2d087850b0198998bf60c01abd9a9ed0f016e786e796e046d68010001000000100000000001e80300000110270000000000000102011d0101010101010101010101010101010101010101010101010101010101011d0202020202020202020202020202020202020202020202020202020202011e0000000190d00300000000000120a107000000000001803a090000000000",
        &mut m,
    );
    golden(
        "ConfigPatch (empty)",
        &ConfigPatch::default(),
        "4449444c056c08cefdf9cb0301e6d6f9bd0402e5bbd9e104019bbdbff90503e8f7fd940702d2d087850b0198998bf60c01abd9a9ed0f016e786e796e046d6801000000000000000000",
        &mut m,
    );
    golden(
        "ConfigResult::Ok",
        &ConfigResult::Ok(config()),
        "4449444c076b02bc8a0101c5fed201046c08cefdf9cb0302e6d6f9bd0479e5bbd9e104029bbdbff90503e8f7fd940779d2d087850b7898998bf60c78abd9a9ed0f786e786d686c038a8ac1f7090587afebf709789797e0fb0d716e066b03d4b4c59a097ff4b895a40b7f9dada9e10b7f010000010000001000000000e803000001102700000000000002011d0101010101010101010101010101010101010101010101010101010101011d02020202020202020202020202020202020202020202020202020202021e00000090d003000000000020a1070000000000803a090000000000",
        &mut m,
    );
    golden(
        "ConfigResult::Err",
        &ConfigResult::Err(CommonError::invalid_argument("purge_batch")),
        "4449444c076b02bc8a0101c5fed201046c08cefdf9cb0302e6d6f9bd0479e5bbd9e104029bbdbff90503e8f7fd940779d2d087850b7898998bf60c78abd9a9ed0f786e786d686c038a8ac1f7090587afebf709789797e0fb0d716e066b03d4b4c59a097ff4b895a40b7f9dada9e10b7f010001010102000000000000001d696e76616c696420617267756d656e743a2070757267655f6261746368",
        &mut m,
    );

    // admin_purge_sessions
    golden(
        "PurgeFilter",
        &purge_filter(),
        "4449444c066c05869ac60201edb1c9ce0402b2cdd9d00603e1c492820e039bd5b7bf0e046b028a80017bcce5c6017f6b028a800168cce5c6017f6b028a800178cce5c6017f6b028a800105cce5c6017f6d7b0100000100011d03030303030303030303030303030303030303030303030303030303030000f153650000000000805abb64000000000010a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0",
        &mut m,
    );
    golden(
        "PurgeFilter (empty)",
        &PurgeFilter::default(),
        "4449444c066c05869ac60201edb1c9ce0402b2cdd9d00603e1c492820e039bd5b7bf0e046b028a80017bcce5c6017f6b028a800168cce5c6017f6b028a800178cce5c6017f6b028a800105cce5c6017f6d7b01000101010101",
        &mut m,
    );
    golden(
        "PurgeJobResult::Ok",
        &PurgeJobResult::Ok(purge_job()),
        "4449444c0b6b02bc8a0101c5fed201086c0582e1b793047ef0bd82b30678d9b78c8c0778b8bfd4a90802f1808f960f786c05869ac60203edb1c9ce0404b2cdd9d00605e1c492820e059bd5b7bf0e066b028a80017bcce5c6017f6b028a800168cce5c6017f6b028a800178cce5c6017f6b028a800107cce5c6017f6d7b6c038a8ac1f7090987afebf709789797e0fb0d716e0a6b03d4b4c59a097ff4b895a40b7f9dada9e10b7f01000000a00f0000000000000c00000000000000000100011d03030303030303030303030303030303030303030303030303030303030000f153650000000000805abb64000000000010a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a000f1536500000000",
        &mut m,
    );
    golden(
        "PurgeJobResult::Err",
        &PurgeJobResult::Err(CommonError::of(CommonErrorCase::Unauthorized)),
        "4449444c0b6b02bc8a0101c5fed201086c0582e1b793047ef0bd82b30678d9b78c8c0778b8bfd4a90802f1808f960f786c05869ac60203edb1c9ce0404b2cdd9d00605e1c492820e059bd5b7bf0e066b028a80017bcce5c6017f6b028a800168cce5c6017f6b028a800178cce5c6017f6b028a800107cce5c6017f6d7b6c038a8ac1f7090987afebf709789797e0fb0d716e0a6b03d4b4c59a097ff4b895a40b7f9dada9e10b7f01000101000100000000000000307468652063616c6c6572206973206e6f7420617574686f72697a656420746f2063616c6c2074686973206d6574686f64",
        &mut m,
    );

    // put_deploy_records and get_deploy_records
    let puts = PutDeployRecordsArg {
        puts: vec![
            deploy_put(DeployPutMode::Create),
            DeployPut { key: deploy_key(0xD2), ..deploy_put(DeployPutMode::Keep) },
            DeployPut { key: deploy_key(0xD3), ..deploy_put(DeployPutMode::Update) },
            DeployPut {
                key: deploy_key(0xD4),
                mode: DeployPutMode::Release,
                rev: 0,
                ttl_secs: 0,
                sealed: Vec::new(),
            },
            DeployPut {
                key: deploy_key(0xD5),
                mode: DeployPutMode::Absent,
                rev: 0,
                ttl_secs: 0,
                sealed: Vec::new(),
            },
        ],
    };
    golden("PutDeployRecordsArg", &puts, "4449444c056c01c4a584d304016d026c059f93c60203e3b2db0278e3a683c304049ca7cc970603b5ba88840f786d7b6b05a7dbfab1027fa5f9ff8e037f9cb68f850b7fd9b59fb60b7fa9f4e7dc0b7f01000520d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d100e8a07e159d97170206010502c0ffee805101000000000020d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d200e8a07e159d97170106010502c0ffee805101000000000020d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d300e8a07e159d97170406010502c0ffee805101000000000020d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d400000000000000000000000000000000000020d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5000000000000000003000000000000000000", &mut m);
    golden(
        "PutDeployRecordsResult::Ok",
        &PutDeployRecordsResult::Ok(PutDeployRecordsOk {
            applied: false,
            outcomes: vec![
                DeployPutOutcome { conflict: true, existing: Some(deploy_record()) },
                DeployPutOutcome { conflict: false, existing: None },
            ],
            now_ns: 1_700_000_900_000_000_000,
        }),
        "4449444c0a6b02bc8a0101c5fed201076c038edeb39d0378bde2b9f1047ea18fc7cf07026d036c02d29492a1027e8bad84f408046e056c079f93c60206e3b2db0278b7fff5810178b3b0dac303689ca7cc970606aaacd9d00678dea7f7da0d786d7b6c038a8ac1f7090887afebf709789797e0fb0d716e096b03cdd4d4aa037fd4b4c59a097ff4b895a40b7f010000002858c2cf9d97170002010120d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d100e8a07e159d971764f1536500000000011d010101010101010101010101010101010101010101010101010101010106010502c0ffee00f1536500000000e4425565000000000000",
        &mut m,
    );
    golden(
        "PutDeployRecordsResult::Err",
        &PutDeployRecordsResult::Err(PutDeployRecordsError::of(
            PutDeployRecordsErrorCase::CapacityExceeded,
        )),
        "4449444c0a6b02bc8a0101c5fed201076c038edeb39d0378bde2b9f1047ea18fc7cf07026d036c02d29492a1027e8bad84f408046e056c079f93c60206e3b2db0278b7fff5810178b3b0dac303689ca7cc970606aaacd9d00678dea7f7da0d786d7b6c038a8ac1f7090887afebf709789797e0fb0d716e096b03cdd4d4aa037fd4b4c59a097ff4b895a40b7f01000101000d0000000000000022746865206465706c6f79207265636f72647320617265206174206361706163697479",
        &mut m,
    );
    golden(
        "GetDeployRecordsArg",
        &GetDeployRecordsArg { keys: vec![deploy_key(0xD1), deploy_key(0xD2)] },
        "4449444c036c01f4c39bb804016d026d7b01000220d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d120d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2",
        &mut m,
    );
    golden(
        "GetDeployRecordsResult::Ok",
        &GetDeployRecordsResult::Ok(GetDeployRecordsOk {
            items: vec![Some(deploy_record()), None],
            epoch: 2,
            now_ns: 1_700_000_900_000_000_000,
        }),
        "4449444c096b02bc8a0101c5fed201066c038edeb39d0378c99ad48e077880d8b2900c026d036e046c079f93c60205e3b2db0278b7fff5810178b3b0dac303689ca7cc970605aaacd9d00678dea7f7da0d786d7b6c038a8ac1f7090787afebf709789797e0fb0d716e086b03d4b4c59a097ff4b895a40b7f9dada9e10b7f010000002858c2cf9d97170200000000000000020120d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d100e8a07e159d971764f1536500000000011d010101010101010101010101010101010101010101010101010101010106010502c0ffee00f1536500000000e44255650000000000",
        &mut m,
    );
    golden(
        "GetDeployRecordsResult::Err",
        &GetDeployRecordsResult::Err(CommonError::of(CommonErrorCase::Unauthorized)),
        "4449444c096b02bc8a0101c5fed201066c038edeb39d0378c99ad48e077880d8b2900c026d036e046c079f93c60205e3b2db0278b7fff5810178b3b0dac303689ca7cc970605aaacd9d00678dea7f7da0d786d7b6c038a8ac1f7090787afebf709789797e0fb0d716e086b03d4b4c59a097ff4b895a40b7f9dada9e10b7f01000101000100000000000000307468652063616c6c6572206973206e6f7420617574686f72697a656420746f2063616c6c2074686973206d6574686f64",
        &mut m,
    );

    // The empty argument records, and admin_set_key_check's.
    golden("get_key_checks argument", &GetKeyChecksArg {}, "4449444c016c000100", &mut m);
    golden("get_status argument", &GetStatusArg {}, "4449444c016c000100", &mut m);
    golden(
        "admin_set_key_check argument",
        &SetKeyCheckArg { kid: 2, check: vec![0x32; KEY_CHECK_LEN], replace: Some(true) },
        "4449444c036c03869ac6027bc8b1daad0401b490a1d90a026d7b6e7e01000210323232323232323232323232323232320101",
        &mut m,
    );

    assert!(m.is_empty(), "wire bytes changed; re-pin only if compatible:\n\n{}", m.join("\n\n"));
}

// --- Evolution rules ------------------------------------------------------------

/// `SessionRecord` as an older canister knew it: without `consumed_at`.
#[derive(CandidType, Deserialize)]
struct SessionRecordV0 {
    #[serde(with = "serde_bytes")]
    key: Vec<u8>,
    seq: u64,
    #[serde(with = "serde_bytes")]
    op_id: Vec<u8>,
    created_at: u64,
    grant_expires_at: u64,
    last_active_at: u64,
    #[serde(with = "serde_bytes")]
    sealed: Vec<u8>,
}

/// `ListChangesArg` as an older backend sends it: without `limit`.
#[derive(CandidType, Deserialize)]
struct ListChangesArgV0 {
    after: u64,
}

/// `ConfigPatch` as an older admin tool sends it.
#[derive(CandidType, Deserialize)]
struct ConfigPatchV0 {
    idle_timeout_secs: Option<u64>,
}

/// `SessionRecord` as a newer canister may send it: with `opt` fields this
/// version does not know.
#[derive(CandidType, Deserialize)]
struct SessionRecordV2 {
    #[serde(with = "serde_bytes")]
    key: Vec<u8>,
    seq: u64,
    #[serde(with = "serde_bytes")]
    op_id: Vec<u8>,
    created_at: u64,
    grant_expires_at: u64,
    last_active_at: u64,
    consumed_at: Option<u64>,
    #[serde(with = "serde_bytes")]
    sealed: Vec<u8>,
    revoked_at: Option<u64>,
    labels: Option<Vec<String>>,
}

/// `Config` as a canister from before the deploy records sends it.
#[derive(CandidType, Deserialize)]
struct ConfigV0 {
    authorized: Vec<candid::Principal>,
    idle_timeout_secs: u64,
    max_sessions: u64,
    max_sessions_per_namespace: u64,
    purge_interval_secs: u32,
    purge_batch: u32,
}

/// `Counters` as that canister sends them.
#[derive(CandidType, Deserialize)]
struct CountersV0 {
    opened: u64,
    consumed: u64,
    abandoned: u64,
    expired: u64,
    idle_purged: u64,
    evicted: u64,
    admin_purged: u64,
    tombstones_collected: u64,
    restores_detected: u64,
}

/// `Status` as that canister sends it.
#[derive(CandidType, Deserialize)]
struct StatusV0 {
    version: String,
    git_commit: String,
    config: ConfigV0,
    sessions: u64,
    tombstones: u64,
    per_namespace: Vec<NamespaceCount>,
    head: u64,
    epoch: u64,
    idle_floor_at: u64,
    key_checks: KeyChecks,
    callers: Vec<CallerStats>,
    purge_job: Option<PurgeJob>,
    counters: CountersV0,
    last_purge_at: u64,
    purge_backlog_secs: u64,
    cycle_balance: candid::Nat,
    stable_memory_bytes: u64,
    now_ns: u64,
}

// A node of this version reads the status and the configuration of a canister
// from before the deploy records, and an operator's tool from before them
// reads this canister's: the fields are `opt`, and so absent or skipped.
#[test]
fn a_status_from_before_the_deploy_records_still_decodes_and_the_reverse() {
    let now = status();
    let c = &now.config;
    let old = StatusV0 {
        version: now.version.clone(),
        git_commit: now.git_commit.clone(),
        config: ConfigV0 {
            authorized: c.authorized.clone(),
            idle_timeout_secs: c.idle_timeout_secs,
            max_sessions: c.max_sessions,
            max_sessions_per_namespace: c.max_sessions_per_namespace,
            purge_interval_secs: c.purge_interval_secs,
            purge_batch: c.purge_batch,
        },
        sessions: now.sessions,
        tombstones: now.tombstones,
        per_namespace: now.per_namespace.clone(),
        head: now.head,
        epoch: now.epoch,
        idle_floor_at: now.idle_floor_at,
        key_checks: now.key_checks.clone(),
        callers: now.callers.clone(),
        purge_job: now.purge_job.clone(),
        counters: CountersV0 {
            opened: 1,
            consumed: 2,
            abandoned: 3,
            expired: 4,
            idle_purged: 5,
            evicted: 6,
            admin_purged: 7,
            tombstones_collected: 8,
            restores_detected: 9,
        },
        last_purge_at: now.last_purge_at,
        purge_backlog_secs: now.purge_backlog_secs,
        cycle_balance: now.cycle_balance.clone(),
        stable_memory_bytes: now.stable_memory_bytes,
        now_ns: now.now_ns,
    };
    let bytes = Encode!(&Result::<StatusV0, CommonError>::Ok(old)).expect("encodes");
    let decoded = Decode!(&bytes, StatusResult).expect("an older status decodes").unwrap();
    let expected = Status {
        config: Config { max_deploy_records: None, max_deploy_bytes: None, ..now.config.clone() },
        counters: Counters {
            deploy_stored: None,
            deploy_removed: None,
            deploy_refused: None,
            ..now.counters.clone()
        },
        deploy_records: None,
        deploy_bytes: None,
        ..now.clone()
    };
    assert_eq!(decoded, expected);
    assert_eq!(decoded.config.deploy_records_cap(), DEFAULT_MAX_DEPLOY_RECORDS);

    let bytes = Encode!(&StatusResult::Ok(now.clone())).expect("encodes");
    let read = Decode!(&bytes, Result<StatusV0, CommonError>).expect("an older reader decodes");
    let read = read.unwrap();
    assert_eq!((read.sessions, read.counters.restores_detected), (now.sessions, 9));
    assert_eq!(read.config.purge_batch, now.config.purge_batch);
}

#[test]
fn payloads_without_later_opt_fields_still_decode() {
    let r = record();
    let v0 = SessionRecordV0 {
        key: r.key.clone(),
        seq: r.seq,
        op_id: r.op_id.clone(),
        created_at: r.created_at,
        grant_expires_at: r.grant_expires_at,
        last_active_at: r.last_active_at,
        sealed: r.sealed.clone(),
    };
    let bytes = Encode!(&Result::<SessionRecordV0, PutSessionError>::Ok(v0)).expect("encodes");
    let decoded = Decode!(&bytes, PutSessionResult).expect("an older reply decodes");
    assert_eq!(decoded, Ok(SessionRecord { consumed_at: None, ..r }));

    let bytes = Encode!(&ListChangesArgV0 { after: 7 }).expect("encodes");
    let decoded = Decode!(&bytes, ListChangesArg).expect("an older request decodes");
    assert_eq!(decoded, ListChangesArg { after: 7, limit: None });

    let bytes = Encode!(&ConfigPatchV0 { idle_timeout_secs: Some(3_600) }).expect("encodes");
    let decoded = Decode!(&bytes, ConfigPatch).expect("an older patch decodes");
    assert_eq!(decoded, ConfigPatch { idle_timeout_secs: Some(3_600), ..ConfigPatch::default() });
}

#[test]
fn unknown_record_fields_are_ignored() {
    let r = record();
    let v2 = SessionRecordV2 {
        key: r.key.clone(),
        seq: r.seq,
        op_id: r.op_id.clone(),
        created_at: r.created_at,
        grant_expires_at: r.grant_expires_at,
        last_active_at: r.last_active_at,
        consumed_at: r.consumed_at,
        sealed: r.sealed.clone(),
        revoked_at: Some(1_700_001_000),
        labels: Some(vec!["new".to_string()]),
    };
    let bytes = Encode!(&Result::<SessionRecordV2, ConsumeCodeError>::Ok(v2)).expect("encodes");
    let decoded = Decode!(&bytes, ConsumeCodeResult).expect("a newer reply decodes");
    assert_eq!(decoded, Ok(r));
}

/// `PutSessionErrorCase` as a newer canister might know it, with a case this
/// crate's readers do not.
#[derive(CandidType, Deserialize)]
enum PutSessionErrorCaseV2 {
    Unauthorized,
    InvalidArgument,
    AlreadyExists,
    Deleted,
    GrantExpired,
    CapacityExceeded,
    RateLimited,
}

/// `PutSessionError` as that newer canister would send it.
#[derive(CandidType, Deserialize)]
struct PutSessionErrorV2 {
    err_code: u64,
    err_case: Option<PutSessionErrorCaseV2>,
    err_str: String,
}

/// `Lookup` with a case added in breach of the evolution rules.
#[derive(CandidType, Deserialize)]
enum LookupV2 {
    Live(SessionRecord),
    Deleted(Tombstone),
    Absent,
    Expired(u64),
}

/// Why errors are records with an `opt` case: a newer canister can add a case,
/// and an older reader decodes it as `err_case = None`, keeping the code and the
/// message, instead of rejecting the whole reply.
#[test]
fn an_unknown_error_case_decodes_as_none() {
    let newer = PutSessionErrorV2 {
        err_code: 99,
        err_case: Some(PutSessionErrorCaseV2::RateLimited),
        err_str: "slow down".to_string(),
    };
    let bytes = Encode!(&Result::<SessionRecord, PutSessionErrorV2>::Err(newer)).expect("encodes");
    assert_eq!(
        Decode!(&bytes, PutSessionResult).expect("decodes"),
        Err(PutSessionError { err_code: 99, err_case: None, err_str: "slow down".to_string() })
    );
    // A case this reader knows still arrives as itself.
    let known = PutSessionErrorV2 {
        err_code: error_code::CAPACITY_EXCEEDED,
        err_case: Some(PutSessionErrorCaseV2::CapacityExceeded),
        err_str: "full".to_string(),
    };
    let bytes = Encode!(&Result::<SessionRecord, PutSessionErrorV2>::Err(known)).expect("encodes");
    let decoded = Decode!(&bytes, PutSessionResult).expect("decodes").unwrap_err();
    assert!(decoded.is(PutSessionErrorCase::CapacityExceeded));
}

/// Why every other returned variant never gains cases: an older reader rejects
/// the whole reply when the new case is sent.
#[test]
fn unknown_variant_cases_are_rejected() {
    let bytes = Encode!(&vec![LookupV2::Absent, LookupV2::Expired(1)]).expect("encodes");
    assert!(Decode!(&bytes, Vec<Lookup>).is_err(), "an unknown lookup case must not decode");
}

// --- Size limits ----------------------------------------------------------------

/// The IC's limit on an ingress message and on a reply.
const MESSAGE_LIMIT: usize = 2 * 1024 * 1024;

fn largest_record() -> SessionRecord {
    SessionRecord {
        key: vec![0xFF; KEY_LEN],
        seq: u64::MAX,
        op_id: vec![0xFF; ID_LEN],
        created_at: u64::MAX,
        grant_expires_at: u64::MAX,
        last_active_at: u64::MAX,
        consumed_at: Some(u64::MAX),
        sealed: vec![0xFF; MAX_SEALED_LEN],
    }
}

fn largest_tombstone() -> Tombstone {
    let reason = [REASON_IDLE, REASON_EVICTED, REASON_ADMIN_PURGE]
        .into_iter()
        .max_by_key(|r| r.len())
        .expect("non-empty");
    Tombstone {
        key: vec![0xFF; KEY_LEN],
        seq: u64::MAX,
        deleted_at: u64::MAX,
        grant_expires_at: u64::MAX,
        reason: reason.to_string(),
    }
}

/// The encoded size of one value, header and type table included, so a
/// multiple of it over-estimates a vector of it.
fn encoded_len<T: CandidType>(value: &T) -> usize {
    Encode!(value).expect("encodes").len()
}

#[test]
fn a_full_change_page_fits_in_a_reply() {
    let per_change = encoded_len(&Change::Live(largest_record()))
        .max(encoded_len(&Change::Deleted(largest_tombstone())));
    let bound = MAX_PAGE_LIMIT as usize * per_change;
    assert!(bound < MESSAGE_LIMIT, "{MAX_PAGE_LIMIT} x {per_change} B = {bound} B");

    let page = ListChangesResult::Ok(ChangesPage {
        changes: vec![Change::Live(largest_record()); MAX_PAGE_LIMIT as usize],
        complete: false,
        next_after: u64::MAX,
        head: u64::MAX,
        epoch: u64::MAX,
        now_ns: u64::MAX,
        idle_timeout_secs: u64::MAX,
        idle_floor_at: u64::MAX,
        key_checks_version: u64::MAX,
    });
    let len = encoded_len(&page);
    assert!(len < MESSAGE_LIMIT, "a full page is {len} B");
}

#[test]
fn a_full_touch_batch_fits_in_a_message() {
    let touch = Touch { key: vec![0xFF; KEY_LEN], last_active_at: u64::MAX };
    let per_touch = encoded_len(&touch);
    let bound = MAX_TOUCH_BATCH * per_touch;
    assert!(bound < MESSAGE_LIMIT, "{MAX_TOUCH_BATCH} x {per_touch} B = {bound} B");
    let len = encoded_len(&TouchSessionsArg { touches: vec![touch; MAX_TOUCH_BATCH] });
    assert!(len < MESSAGE_LIMIT, "a full batch is {len} B");
}

#[test]
fn a_full_lookup_fits_in_a_reply() {
    let per_lookup = encoded_len(&Lookup::Live(largest_record()))
        .max(encoded_len(&Lookup::Deleted(largest_tombstone())));
    let bound = MAX_GET_KEYS * per_lookup;
    assert!(bound < MESSAGE_LIMIT, "{MAX_GET_KEYS} x {per_lookup} B = {bound} B");
    let reply = GetSessionsResult::Ok(GetSessionsOk {
        items: vec![Lookup::Live(largest_record()); MAX_GET_KEYS],
        epoch: u64::MAX,
        now_ns: u64::MAX,
    });
    let len = encoded_len(&reply);
    assert!(len < MESSAGE_LIMIT, "a full reply is {len} B");
}

fn largest_deploy_record() -> DeployRecord {
    DeployRecord {
        key: vec![0xFF; DEPLOY_KEY_LEN],
        owner: candid::Principal::from_slice(&[0xFF; 29]),
        rev: u64::MAX,
        created_at: u64::MAX,
        updated_at: u64::MAX,
        expires_at: u64::MAX,
        sealed: vec![0xFF; MAX_DEPLOY_SEALED_LEN],
    }
}

#[test]
fn a_full_batch_of_deploy_puts_fits_in_a_message_and_its_reply() {
    let put = DeployPut {
        key: vec![0xFF; DEPLOY_KEY_LEN],
        mode: DeployPutMode::Update,
        rev: u64::MAX,
        ttl_secs: u64::MAX,
        sealed: vec![0xFF; MAX_DEPLOY_SEALED_LEN],
    };
    let len = encoded_len(&PutDeployRecordsArg { puts: vec![put; MAX_DEPLOY_PUTS] });
    assert!(len < MESSAGE_LIMIT, "a full batch is {len} B");
    // Every put in conflict, each answered with the record in its way.
    let outcome = DeployPutOutcome { conflict: true, existing: Some(largest_deploy_record()) };
    let reply = PutDeployRecordsResult::Ok(PutDeployRecordsOk {
        applied: false,
        outcomes: vec![outcome; MAX_DEPLOY_PUTS],
        now_ns: u64::MAX,
    });
    let len = encoded_len(&reply);
    assert!(len < MESSAGE_LIMIT, "its reply is {len} B");
}

#[test]
fn a_full_deploy_lookup_fits_in_a_reply() {
    let per_item = encoded_len(&Some(largest_deploy_record()));
    let bound = MAX_DEPLOY_GET_KEYS * per_item;
    assert!(bound < MESSAGE_LIMIT, "{MAX_DEPLOY_GET_KEYS} x {per_item} B = {bound} B");
    let reply = GetDeployRecordsResult::Ok(GetDeployRecordsOk {
        items: vec![Some(largest_deploy_record()); MAX_DEPLOY_GET_KEYS],
        epoch: u64::MAX,
        now_ns: u64::MAX,
    });
    let len = encoded_len(&reply);
    assert!(len < MESSAGE_LIMIT, "a full reply is {len} B");
}
