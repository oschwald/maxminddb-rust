#![no_main]

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use libfuzzer_sys::fuzz_target;
use maxminddb::{path, LookupResult, Reader, WithinOptions};

mod common;

// Distinct offsets can point to the same large value. Limit decoding
// without cutting short network iteration or database verification.
const MAX_DECODED_OFFSETS: usize = 64;

// The mixed database has an IPv6 tree with an IPv4 subtree, so patches also
// reach the IPv6 index and the IPv4 index built below the IPv4 start node.
// The decoder database adds nested maps and arrays for path lookups.
const SEED_DATABASES: [&[u8]; 3] = [
    include_bytes!("../../test-data/test-data/MaxMind-DB-test-ipv4-24.mmdb"),
    include_bytes!("../../test-data/test-data/MaxMind-DB-test-mixed-24.mmdb"),
    include_bytes!("../../test-data/test-data/MaxMind-DB-test-decoder.mmdb"),
];

fn exercise_lookup(lookup: &LookupResult<'_, &[u8]>, decoded: &mut HashSet<usize>) {
    let _ = lookup.network();
    if let Some(offset) = lookup.offset() {
        if decoded.len() >= MAX_DECODED_OFFSETS || !decoded.insert(offset) {
            return;
        }
    }

    let _ = lookup.decode::<common::FuzzValue>();
    let _ = lookup.decode::<common::FuzzMap>();
    let _ = lookup.decode::<common::FuzzRecord>();
    let _ = lookup.decode::<common::FuzzEnum>();

    let _ = lookup.decode_path::<&str>(&path!["ip"]);
    let _ = lookup.decode_path::<common::FuzzValue>(&path!["array", 0]);
    let _ = lookup.decode_path::<u32>(&path!["map", "mapX", "arrayX", 1]);
}

fn exercise_database(data: &[u8], address_seed: &[u8]) {
    let Ok(reader) = Reader::from_source(data) else {
        return;
    };

    let _ = reader.verify();
    let direct = Reader::from_source(data).unwrap().without_lookup_index();

    let mut addresses = vec![
        IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
        IpAddr::V4(Ipv4Addr::new(89, 160, 20, 128)),
        IpAddr::V4(Ipv4Addr::BROADCAST),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
        IpAddr::V6(Ipv6Addr::from(u128::MAX)),
    ];
    // Let the fuzzer choose addresses too, so it can reach every index slot.
    for chunk in address_seed.rchunks(16).take(4) {
        let mut bytes = [0u8; 16];
        bytes[..chunk.len()].copy_from_slice(chunk);
        addresses.push(IpAddr::V4(Ipv4Addr::new(
            bytes[0], bytes[1], bytes[2], bytes[3],
        )));
        addresses.push(IpAddr::V6(Ipv6Addr::from(bytes)));
    }
    let describe = |lookup: &Result<LookupResult<'_, &[u8]>, maxminddb::MaxMindDbError>| {
        lookup
            .as_ref()
            .map(|result| (result.offset(), result.network().map_err(|e| e.to_string())))
            .map_err(|e| e.to_string())
    };
    let mut decoded = HashSet::new();
    for address in addresses {
        let indexed = reader.lookup(address);
        assert_eq!(describe(&indexed), describe(&direct.lookup(address)));
        if let Ok(lookup) = &indexed {
            exercise_lookup(lookup, &mut decoded);
        }
    }

    if let Ok(networks) = reader.networks(WithinOptions::default()) {
        for lookup in networks.take(256).flatten() {
            exercise_lookup(&lookup, &mut decoded);
        }
    }
}

fuzz_target!(|data: &[u8]| {
    // Exercise arbitrary files for parser and metadata coverage.
    exercise_database(data, data);

    // Also interpret the input as byte patches against a valid tiny database.
    // This keeps enough structure intact for mutations to reach search-tree and
    // data-section decoding quickly, without needing a checked-in corpus copy.
    let (patches, _) = data.as_chunks::<3>();
    for seed in SEED_DATABASES {
        let mut database = seed.to_vec();
        for &[high, low, byte] in patches {
            let offset = usize::from(u16::from_be_bytes([high, low])) % database.len();
            database[offset] = byte;
        }
        exercise_database(&database, data);
    }
});
