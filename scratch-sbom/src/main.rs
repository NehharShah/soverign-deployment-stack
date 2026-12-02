fn main() {
    let packages = r#"{"name":"openssl","SPDXID":"SPDXRef-Pkg-a","versionInfo":"1.2.3",
        "downloadLocation":"NOASSERTION","checksums":[{"algorithm":"SHA256",
        "checksumValue":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}]}"#;
    let json = format!(
        r#"{{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT",
        "name":"payments-image","creationInfo":{{"created":"2026-12-02T00:00:00Z",
        "creators":["Tool: syft-1.18.0","Organization: acme"]}},"packages":[{packages}]}}"#
    );
    match sovereign::sbom::parse_sbom(json.as_bytes()) {
        Ok(doc) => println!("OK {} packages", doc.packages().len()),
        Err(error) => println!("ERR {error:?}"),
    }
}
