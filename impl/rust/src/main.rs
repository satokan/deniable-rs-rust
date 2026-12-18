//! Hex/JSON CLI for cross-checking the pure Rust implementation.
use deniable_rs_check::{falcon, mayo, reference};
use serde_json::{json, Value};

fn hex_arg(s: &str) -> Result<Vec<u8>, String> {
    hex::decode(s).map_err(|e| e.to_string())
}

fn load_falcon_key(path: &str) -> Result<reference::FalconKey, String> {
    let source = std::fs::read(path).map_err(|e| e.to_string())?;
    let value: Value = serde_json::from_slice(&source).map_err(|e| e.to_string())?;
    let field = |name: &str| -> Result<Vec<i64>, String> {
        value[name]
            .as_array()
            .ok_or_else(|| format!("missing {name}"))?
            .iter()
            .map(|x| x.as_i64().ok_or_else(|| format!("invalid {name}")))
            .collect()
    };
    let key =
        reference::FalconKey::from_polys(&field("f")?, &field("g")?, &field("F")?, &field("G")?)?;
    if value["pk"].as_str() != Some(&hex::encode(&key.pk)) {
        return Err("Falcon key file public key mismatch".into());
    }
    Ok(key)
}

fn run() -> Result<String, String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    match a.as_slice() {
        ["falcon-verify", pk0, pk1, msg, sig] => Ok((falcon::verify(
            &hex_arg(pk0)?, &hex_arg(pk1)?, &hex_arg(msg)?, &hex_arg(sig)?) as u8).to_string()),
        ["mayo-verify", pk0, pk1, msg, sig] => Ok((mayo::verify(
            &hex_arg(pk0)?, &hex_arg(pk1)?, &hex_arg(msg)?, &hex_arg(sig)?) as u8).to_string()),
        ["mayo-keygen", seed] => {
            let (pk, sk) = mayo::keygen(&hex_arg(seed)?);
            Ok(format!("{} {}", hex::encode(pk), hex::encode(sk)))
        }
        ["mayo-sign", sk, other, msg, seed] => {
            let sig = mayo::sign(&hex_arg(sk)?, &hex_arg(other)?, &hex_arg(msg)?, &hex_arg(seed)?)
                .ok_or("MayoRS signing failed")?;
            Ok(hex::encode(sig))
        }
        ["falcon-ref-keygen", seed] => {
            let key = reference::FalconKey::generate(&hex_arg(seed)?)?;
            let (f, g, big_f, big_g) = key.private_polys();
            Ok(json!({"pk": hex::encode(&key.pk), "f": f, "g": g,
                "F": big_f, "G": big_g}).to_string())
        }
        ["falcon-ref-sign", keyfile, other_pk, msg, seed] => {
            let mut key = load_falcon_key(keyfile)?;
            let pk = key.pk.clone();
            let other_pk = hex_arg(other_pk)?;
            let msg = hex_arg(msg)?;
            let mut rng = reference::TestShakeRandom::new(&hex_arg(seed)?);
            let sig = reference::falcon_sign(&pk, &other_pk, &msg,
                &mut |n| rng.bytes(n), &mut key)?;
            Ok(hex::encode(sig))
        }
        _ => Err("usage: falcon-verify|mayo-verify pk0 pk1 msg sig; mayo-keygen seed; mayo-sign sk otherpk msg seed; falcon-ref-keygen seed; falcon-ref-sign keyfile otherpk msg seed".into()),
    }
}

fn main() {
    match run() {
        Ok(out) => println!("{out}"),
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(1);
        }
    }
}
