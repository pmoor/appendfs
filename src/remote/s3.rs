use crate::remote::sigv4::SigV4Signer;
use crate::remote::{RemoteObject, RemoteStore};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::time::Duration;
use url::Url;

#[derive(Debug)]
pub(crate) struct PreparedRequest {
    pub(crate) url: String,
    pub(crate) headers: Vec<(String, String)>,
}

/// S3-compatible remote storage client using standard S3 REST operations.
#[derive(Debug, Clone)]
pub struct S3RemoteStore {
    pub bucket: String,
    pub region: String,
    pub endpoint: Option<String>,
    pub prefix: String,
    pub signer: Option<SigV4Signer>,
    pub storage_class: Option<String>,
    agent: ureq::Agent,
}

impl S3RemoteStore {
    pub fn new(
        bucket: impl Into<String>,
        region: impl Into<String>,
        endpoint: Option<String>,
        prefix: impl Into<String>,
        signer: Option<SigV4Signer>,
        storage_class: Option<String>,
    ) -> Self {
        let agent = ureq::builder()
            .timeout_connect(Duration::from_secs(10))
            .timeout_read(Duration::from_secs(60))
            .timeout_write(Duration::from_secs(60))
            .build();

        let mut p = prefix.into();
        if !p.is_empty() && !p.ends_with('/') {
            p.push('/');
        }

        Self {
            bucket: bucket.into(),
            region: region.into(),
            endpoint,
            prefix: p,
            signer,
            storage_class,
            agent,
        }
    }

    fn full_key(&self, key: &str) -> String {
        let trimmed = key.trim_start_matches('/');
        format!("{}{}", self.prefix, trimmed)
    }

    /// Returns `(base_url, host_header, canonical_base_path)`.
    ///
    /// Without an endpoint the target is AWS, addressed virtual-hosted style
    /// (`{bucket}.s3.{region}.amazonaws.com`), AWS's recommended form.
    /// A custom endpoint is addressed path-style (`{endpoint}/{bucket}`): the one form every S3-compatible
    /// service accepts (GCS, R2, MinIO, AWS regional endpoints), including on IPs and `localhost`.
    fn resolve_endpoint(&self) -> (String, String, String) {
        if let Some(ref ep) = self.endpoint {
            let parsed = Url::parse(ep).unwrap_or_else(|_| Url::parse("http://127.0.0.1:9000").unwrap());
            let host_header = match parsed.port() {
                Some(port) => format!("{}:{}", parsed.host_str().unwrap_or(""), port),
                None => parsed.host_str().unwrap_or("").to_string(),
            };
            let base = ep.trim_end_matches('/');
            (
                format!("{}/{}", base, self.bucket),
                host_header,
                format!("/{}", self.bucket),
            )
        } else {
            let host = format!("{}.s3.{}.amazonaws.com", self.bucket, self.region);
            (format!("https://{}", host), host, "".to_string())
        }
    }

    fn format_now_datetime() -> String {
        let now = std::time::SystemTime::now();
        let dur = now.duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
        let secs = dur.as_secs();

        // Standard UTC breakdown
        let days = secs / 86400;
        let rem_secs = secs % 86400;
        let hours = rem_secs / 3600;
        let minutes = (rem_secs % 3600) / 60;
        let seconds = rem_secs % 60;

        let (year, month, day) = days_to_date(days);
        format!(
            "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
            year, month, day, hours, minutes, seconds
        )
    }

    fn sign_and_build_req(
        &self,
        method: &str,
        raw_key: &str,
        query: &[(String, String)],
        extra_headers: &[(String, String)],
        payload_sha256: &str,
    ) -> io::Result<ureq::Request> {
        let prepared = self.prepare_request(
            method,
            raw_key,
            query,
            extra_headers,
            payload_sha256,
            &Self::format_now_datetime(),
        );

        let mut req = match method {
            "GET" => self.agent.get(&prepared.url),
            "PUT" => self.agent.put(&prepared.url),
            "HEAD" => self.agent.head(&prepared.url),
            "DELETE" => self.agent.delete(&prepared.url),
            _ => return Err(io::Error::new(io::ErrorKind::Unsupported, method)),
        };
        for (k, v) in query {
            req = req.query(k, v);
        }
        for (k, v) in &prepared.headers {
            req = req.set(k, v);
        }
        Ok(req)
    }

    /// Resolves the request URL and the headers to send (signed at `datetime`, `YYYYMMDDTHHMMSSZ`).
    /// The `Host` header is derived from the URL by the HTTP client and is not part of `headers`.
    pub(crate) fn prepare_request(
        &self,
        method: &str,
        raw_key: &str,
        query: &[(String, String)],
        extra_headers: &[(String, String)],
        payload_sha256: &str,
        datetime: &str,
    ) -> PreparedRequest {
        let (base_url, host_header, canonical_base_path) = self.resolve_endpoint();
        let key_path = if raw_key.is_empty() {
            "".to_string()
        } else {
            format!("/{}", raw_key.trim_start_matches('/'))
        };

        let url = format!("{}{}", base_url, key_path);
        let canonical_path = format!("{}{}", canonical_base_path, key_path);

        let mut signed_headers = BTreeMap::new();
        signed_headers.insert("host".to_string(), host_header);
        for (k, v) in extra_headers {
            signed_headers.insert(k.to_ascii_lowercase(), v.clone());
        }

        let mut headers = Vec::new();
        if let Some(ref signer) = self.signer {
            let (auth, date, sha) = signer.sign_request(
                method,
                &canonical_path,
                query,
                &signed_headers,
                payload_sha256,
                datetime,
            );
            headers.push(("Authorization".to_string(), auth));
            headers.push(("x-amz-date".to_string(), date));
            headers.push(("x-amz-content-sha256".to_string(), sha));
        }
        headers.extend(extra_headers.iter().cloned());

        PreparedRequest { url, headers }
    }

    fn parse_error_response(resp: ureq::Response) -> io::Error {
        let status = resp.status();
        let mut reader = resp.into_reader();
        let mut body = String::new();
        let _ = reader.read_to_string(&mut body);

        // Try extracting <Code> and <Message> from S3 error XML
        let S3ErrorXml { code, message } = quick_xml::de::from_str(&body).unwrap_or_default();

        let kind = match status {
            404 => io::ErrorKind::NotFound,
            400 if code == "BadDigest" => io::ErrorKind::InvalidData,
            401 | 403 => io::ErrorKind::PermissionDenied,
            429 | 503 => io::ErrorKind::WouldBlock,
            _ => io::ErrorKind::Other,
        };

        if !code.is_empty() || !message.is_empty() {
            io::Error::new(kind, format!("S3 error HTTP {} [{}]: {}", status, code, message))
        } else {
            io::Error::new(kind, format!("S3 error HTTP {}: {}", status, body.trim()))
        }
    }
}

impl RemoteStore for S3RemoteStore {
    fn list_objects(&self, prefix: &str) -> io::Result<Vec<RemoteObject>> {
        let full_prefix = format!("{}{}", self.prefix, prefix.trim_start_matches('/'));
        let mut continuation_token: Option<String> = None;
        let mut results = Vec::new();

        loop {
            let mut query = vec![
                ("list-type".to_string(), "2".to_string()),
                ("prefix".to_string(), full_prefix.clone()),
            ];
            if let Some(ref token) = continuation_token {
                query.push(("continuation-token".to_string(), token.clone()));
            }

            let req = self.sign_and_build_req(
                "GET",
                "",
                &query,
                &[],
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            )?;

            let resp = match req.call() {
                Ok(r) => r,
                Err(ureq::Error::Status(_, resp)) => return Err(Self::parse_error_response(resp)),
                Err(e) => return Err(io::Error::other(e)),
            };

            let mut reader = resp.into_reader();
            let mut xml_str = String::new();
            reader.read_to_string(&mut xml_str)?;

            let (page_objects, next_token) = parse_list_objects_v2_page(&xml_str, &self.prefix)?;
            results.extend(page_objects);
            continuation_token = next_token;
            if continuation_token.is_none() {
                break;
            }
        }

        Ok(results)
    }

    fn head_object(&self, key: &str) -> io::Result<Option<RemoteObject>> {
        let full_key = self.full_key(key);
        let req = self.sign_and_build_req(
            "HEAD",
            &full_key,
            &[],
            &[],
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        )?;

        match req.call() {
            Ok(resp) => {
                let size = resp
                    .header("content-length")
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(0);
                let etag = resp.header("etag").map(|e| e.trim_matches('"').to_string());
                let storage_class = resp.header("x-amz-storage-class").map(|s| s.to_string());
                Ok(Some(RemoteObject {
                    key: key.to_string(),
                    size,
                    etag,
                    last_modified: None,
                    storage_class,
                }))
            }
            Err(ureq::Error::Status(404, _)) => Ok(None),
            Err(ureq::Error::Status(_, resp)) => Err(Self::parse_error_response(resp)),
            Err(e) => Err(io::Error::other(e)),
        }
    }

    fn put_object(&self, key: &str, reader: &mut dyn Read, len: u64, content_md5: Option<&[u8; 16]>) -> io::Result<()> {
        let full_key = self.full_key(key);
        let mut extra_headers = vec![
            ("Content-Length".to_string(), len.to_string()),
            ("Content-Type".to_string(), "application/octet-stream".to_string()),
        ];
        if let Some(ref sc) = self.storage_class {
            extra_headers.push(("x-amz-storage-class".to_string(), sc.clone()));
        }
        if let Some(md5_bytes) = content_md5 {
            use base64::Engine;
            let b64 = base64::engine::general_purpose::STANDARD.encode(md5_bytes);
            extra_headers.push(("Content-MD5".to_string(), b64));
        }

        let req = self.sign_and_build_req("PUT", &full_key, &[], &extra_headers, "UNSIGNED-PAYLOAD")?;

        match req.send(reader.take(len)) {
            Ok(_) => Ok(()),
            Err(ureq::Error::Status(_, resp)) => Err(Self::parse_error_response(resp)),
            Err(e) => Err(io::Error::other(e)),
        }
    }

    fn get_object(&self, key: &str, writer: &mut dyn Write) -> io::Result<u64> {
        let full_key = self.full_key(key);
        let req = self.sign_and_build_req(
            "GET",
            &full_key,
            &[],
            &[],
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        )?;

        let resp = match req.call() {
            Ok(r) => r,
            Err(ureq::Error::Status(_, resp)) => return Err(Self::parse_error_response(resp)),
            Err(e) => return Err(io::Error::other(e)),
        };

        let mut body_reader = resp.into_reader();
        io::copy(&mut body_reader, writer)
    }

    fn get_object_range(&self, key: &str, offset: u64, len: u64, writer: &mut dyn Write) -> io::Result<u64> {
        let full_key = self.full_key(key);
        let range_header = format!("bytes={}-{}", offset, offset + len - 1);
        let extra_headers = vec![("Range".to_string(), range_header)];

        let req = self.sign_and_build_req(
            "GET",
            &full_key,
            &[],
            &extra_headers,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        )?;

        let resp = match req.call() {
            Ok(r) => r,
            Err(ureq::Error::Status(_, resp)) => return Err(Self::parse_error_response(resp)),
            Err(e) => return Err(io::Error::other(e)),
        };

        let mut body_reader = resp.into_reader();
        io::copy(&mut body_reader, writer)
    }

    fn delete_object(&self, key: &str) -> io::Result<()> {
        let full_key = self.full_key(key);
        let req = self.sign_and_build_req(
            "DELETE",
            &full_key,
            &[],
            &[],
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        )?;

        match req.call() {
            Ok(_) => Ok(()),
            Err(ureq::Error::Status(404, _)) => Ok(()), // S3 delete idempotent
            Err(ureq::Error::Status(_, resp)) => Err(Self::parse_error_response(resp)),
            Err(e) => Err(io::Error::other(e)),
        }
    }
}

#[derive(Deserialize, Default)]
struct S3ErrorXml {
    #[serde(rename = "Code", default)]
    code: String,
    #[serde(rename = "Message", default)]
    message: String,
}

#[derive(Deserialize, Default)]
struct ListBucketResult {
    #[serde(rename = "IsTruncated", default)]
    is_truncated: String,
    #[serde(rename = "NextContinuationToken", default)]
    next_continuation_token: Option<String>,
    #[serde(rename = "Contents", default)]
    contents: Vec<ContentsXml>,
}

#[derive(Deserialize)]
struct ContentsXml {
    #[serde(rename = "Key")]
    key: String,
    #[serde(rename = "Size", default)]
    size: u64,
    #[serde(rename = "ETag", default)]
    etag: String,
    #[serde(rename = "StorageClass", default)]
    storage_class: Option<String>,
}

fn parse_list_objects_v2_page(xml_str: &str, global_prefix: &str) -> io::Result<(Vec<RemoteObject>, Option<String>)> {
    let parsed: ListBucketResult = quick_xml::de::from_str(xml_str)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("invalid S3 list XML: {e}")))?;

    let results = parsed
        .contents
        .into_iter()
        .map(|entry| {
            let rel_key = entry.key.strip_prefix(global_prefix).unwrap_or(&entry.key).to_string();
            RemoteObject {
                key: rel_key,
                size: entry.size,
                etag: Some(entry.etag.trim_matches('"').to_string()),
                last_modified: None,
                storage_class: entry.storage_class.filter(|s| !s.is_empty()),
            }
        })
        .collect();

    let next_continuation = if parsed.is_truncated.trim().eq_ignore_ascii_case("true") {
        parsed.next_continuation_token.filter(|s| !s.is_empty())
    } else {
        None
    };

    Ok((results, next_continuation))
}

fn days_to_date(days_since_epoch: u64) -> (u64, u64, u64) {
    // Gregorian cycle calculation
    let z = days_since_epoch + 719468;
    let era = z / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::remote::FakeS3Server;

    fn client(server: &FakeS3Server, storage_class: Option<String>) -> S3RemoteStore {
        let signer = SigV4Signer::new("TESTKEY", "TESTSECRET", "us-east-1");
        S3RemoteStore::new(
            "mybucket",
            "us-east-1",
            Some(server.endpoint()),
            "test_prefix",
            Some(signer),
            storage_class,
        )
    }

    #[test]
    fn test_s3_put_object_storage_class_header() {
        let server = FakeS3Server::start("mybucket");
        let store = client(&server, Some("INTELLIGENT_TIERING".to_string()));

        let data = b"storage class payload";
        store
            .put_object("gen1.log", &mut &data[..], data.len() as u64, None)
            .unwrap();

        let requests = server.requests();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].header("x-amz-storage-class"), Some("INTELLIGENT_TIERING"));
        let auth = requests[0]
            .header("authorization")
            .expect("Authorization header must be present");
        assert!(
            auth.contains("x-amz-storage-class"),
            "SigV4 SignedHeaders must include x-amz-storage-class: {}",
            auth
        );
        assert_eq!(
            server.store().get_raw_bytes("test_prefix/gen1.log").as_deref(),
            Some(&data[..])
        );
    }

    #[test]
    fn test_s3_put_object_no_storage_class_default() {
        let server = FakeS3Server::start("mybucket");
        let store = client(&server, None);

        let data = b"payload";
        store
            .put_object("gen1.log", &mut &data[..], data.len() as u64, None)
            .unwrap();

        let requests = server.requests();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].header("x-amz-storage-class"), None);
    }

    #[test]
    fn test_s3_object_round_trip() {
        let server = FakeS3Server::start("mybucket");
        let store = client(&server, None);

        let data: Vec<u8> = (0..=255u8).cycle().take(10_000).collect();
        let md5: [u8; 16] = *md5::compute(&data);
        store
            .put_object("000001.log", &mut data.as_slice(), data.len() as u64, Some(&md5))
            .unwrap();

        let head = store.head_object("000001.log").unwrap().expect("object must exist");
        assert_eq!(head.key, "000001.log");
        assert_eq!(head.size, data.len() as u64);
        assert_eq!(head.etag.as_deref(), Some(hex::encode(md5).as_str()));

        let mut full = Vec::new();
        assert_eq!(store.get_object("000001.log", &mut full).unwrap(), data.len() as u64);
        assert_eq!(full, data);

        let mut range = Vec::new();
        assert_eq!(
            store.get_object_range("000001.log", 1000, 300, &mut range).unwrap(),
            300
        );
        assert_eq!(range, &data[1000..1300]);

        let listed = store.list_objects("").unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].key, "000001.log");
        assert_eq!(listed[0].size, data.len() as u64);

        store.delete_object("000001.log").unwrap();
        assert!(store.head_object("000001.log").unwrap().is_none());
        // Deleting a missing key is not an error.
        store.delete_object("000001.log").unwrap();

        let err = store.get_object("000001.log", &mut Vec::new()).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        assert!(err.to_string().contains("NoSuchKey"), "{}", err);

        // Path-style addressing puts the bucket first, then the configured prefix.
        let paths: Vec<_> = server
            .requests()
            .iter()
            .map(|r| format!("{} {}", r.method, r.path))
            .collect();
        assert_eq!(
            paths,
            [
                "PUT /mybucket/test_prefix/000001.log",
                "HEAD /mybucket/test_prefix/000001.log",
                "GET /mybucket/test_prefix/000001.log",
                "GET /mybucket/test_prefix/000001.log",
                "GET /mybucket",
                "DELETE /mybucket/test_prefix/000001.log",
                "HEAD /mybucket/test_prefix/000001.log",
                "DELETE /mybucket/test_prefix/000001.log",
                "GET /mybucket/test_prefix/000001.log",
            ]
        );
        assert_eq!(server.requests()[2].header("range"), None);
        assert_eq!(server.requests()[3].header("range"), Some("bytes=1000-1299"));
    }

    #[test]
    fn test_s3_list_objects_follows_continuation_tokens() {
        let server = FakeS3Server::start("mybucket");
        server.set_list_page_size(2);
        for key in [
            "test_prefix/a",
            "test_prefix/b",
            "test_prefix/c",
            "test_prefix/d",
            "test_prefix/e",
        ] {
            server.store().put_object(key, &mut &b"x"[..], 1, None).unwrap();
        }
        // Outside the client's prefix; must never be listed.
        server.store().put_object("other/f", &mut &b"x"[..], 1, None).unwrap();

        let store = client(&server, None);
        let keys: Vec<_> = store.list_objects("").unwrap().into_iter().map(|o| o.key).collect();
        assert_eq!(keys, ["a", "b", "c", "d", "e"]);

        let requests = server.requests();
        assert_eq!(requests.len(), 3);
        for request in &requests {
            assert_eq!(request.query_param("list-type"), Some("2"));
            assert_eq!(request.query_param("prefix"), Some("test_prefix/"));
        }
        assert_eq!(requests[0].query_param("continuation-token"), None);
        assert_eq!(requests[1].query_param("continuation-token"), Some("test_prefix/b"));
        assert_eq!(requests[2].query_param("continuation-token"), Some("test_prefix/d"));
    }

    #[test]
    fn test_s3_head_object_missing_returns_none() {
        let server = FakeS3Server::start("mybucket");
        let store = client(&server, None);
        assert!(store.head_object("missing.log").unwrap().is_none());
    }

    #[test]
    fn test_s3_put_object_bad_digest_is_rejected() {
        let server = FakeS3Server::start("mybucket");
        let store = client(&server, None);

        let data = b"payload";
        let wrong_md5: [u8; 16] = *md5::compute(b"something else");
        let err = store
            .put_object("gen1.log", &mut &data[..], data.len() as u64, Some(&wrong_md5))
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("BadDigest"), "{}", err);
        assert!(server.store().object_len("test_prefix/gen1.log").is_none());
    }

    #[test]
    fn test_s3_error_responses_map_to_error_kinds() {
        let server = FakeS3Server::start("mybucket");
        let store = client(&server, None);
        server
            .store()
            .put_object("test_prefix/k", &mut &b"x"[..], 1, None)
            .unwrap();

        for (status, code, kind) in [
            (403, "AccessDenied", io::ErrorKind::PermissionDenied),
            (503, "SlowDown", io::ErrorKind::WouldBlock),
            (500, "InternalError", io::ErrorKind::Other),
        ] {
            server.fail_next_request(status, code);
            let err = store.get_object("k", &mut Vec::new()).unwrap_err();
            assert_eq!(err.kind(), kind, "HTTP {} {}", status, code);
            assert!(err.to_string().contains(code), "{}", err);
        }

        // The injected failures are one-shot; the object is still served afterwards.
        let mut out = Vec::new();
        store.get_object("k", &mut out).unwrap();
        assert_eq!(out, b"x");
    }

    #[test]
    fn test_s3_unknown_bucket_is_not_found() {
        let server = FakeS3Server::start("otherbucket");
        let store = client(&server, None);
        let err = store.list_objects("").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        assert!(err.to_string().contains("NoSuchBucket"), "{}", err);
    }

    #[test]
    fn test_parse_list_objects_v2_page() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
    <Name>mybucket</Name>
    <Prefix>vol1/</Prefix>
    <KeyCount>2</KeyCount>
    <MaxKeys>2</MaxKeys>
    <IsTruncated>true</IsTruncated>
    <NextContinuationToken>token12345</NextContinuationToken>
    <Contents>
        <Key>vol1/000001.log</Key>
        <Size>1048576</Size>
        <ETag>"abc123etag"</ETag>
        <StorageClass>INTELLIGENT_TIERING</StorageClass>
    </Contents>
    <Contents>
        <Key>vol1/000001.summary</Key>
        <Size>512</Size>
        <ETag>"def456etag"</ETag>
    </Contents>
</ListBucketResult>"#;

        let (objects, next_token) = parse_list_objects_v2_page(xml, "vol1/").unwrap();
        assert_eq!(next_token.as_deref(), Some("token12345"));
        assert_eq!(objects.len(), 2);

        assert_eq!(objects[0].key, "000001.log");
        assert_eq!(objects[0].size, 1048576);
        assert_eq!(objects[0].etag.as_deref(), Some("abc123etag"));
        assert_eq!(objects[0].storage_class.as_deref(), Some("INTELLIGENT_TIERING"));

        assert_eq!(objects[1].key, "000001.summary");
        assert_eq!(objects[1].size, 512);
        assert_eq!(objects[1].etag.as_deref(), Some("def456etag"));
        assert_eq!(objects[1].storage_class, None);
    }

    #[test]
    fn test_parse_list_objects_v2_page_unescapes_entities() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
    <IsTruncated>false</IsTruncated>
    <Contents>
        <Key>vol1/a&amp;b&lt;c&gt;&#46;log</Key>
        <Size>42</Size>
        <ETag>&quot;abc123&quot;</ETag>
    </Contents>
</ListBucketResult>"#;

        let (objects, next_token) = parse_list_objects_v2_page(xml, "vol1/").unwrap();
        assert_eq!(next_token, None);
        assert_eq!(objects.len(), 1);
        assert_eq!(objects[0].key, "a&b<c>.log");
        assert_eq!(objects[0].size, 42);
        assert_eq!(objects[0].etag.as_deref(), Some("abc123"));
    }

    #[test]
    fn test_parse_list_objects_v2_page_rejects_malformed_xml() {
        let err = parse_list_objects_v2_page("<ListBucketResult><Contents>", "vol1/").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn test_parse_s3_error_xml_unescapes_entities_and_defaults_on_invalid() {
        let xml = r#"<Error><Code>AccessDenied</Code><Message>a &amp; b&#46;</Message></Error>"#;
        let parsed: S3ErrorXml = quick_xml::de::from_str(xml).unwrap();
        assert_eq!(parsed.code, "AccessDenied");
        assert_eq!(parsed.message, "a & b.");

        let fallback: S3ErrorXml = quick_xml::de::from_str("502 Bad Gateway").unwrap_or_default();
        assert_eq!(fallback.code, "");
        assert_eq!(fallback.message, "");
    }

    #[test]
    fn test_parse_list_objects_v2_page_filters_empty_storage_class_and_case_insensitive_truncated() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult>
    <IsTruncated>True</IsTruncated>
    <NextContinuationToken>tok</NextContinuationToken>
    <Contents>
        <Key>vol1/a</Key>
        <Size>1</Size>
        <ETag>"e"</ETag>
        <StorageClass></StorageClass>
    </Contents>
</ListBucketResult>"#;

        let (objects, next_token) = parse_list_objects_v2_page(xml, "vol1/").unwrap();
        assert_eq!(next_token.as_deref(), Some("tok"));
        assert_eq!(objects[0].storage_class, None);
    }
}
