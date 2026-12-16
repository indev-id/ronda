//! Lists tags with the git wire protocol.
//!
//! Works for every git host without an API, a token or a rate limit, and returns
//! all tags in one request. Protocol v2 lets us ask for `refs/tags/` only, which
//! keeps the answer small for repositories with many pull requests.

use super::Endpoints;
use crate::http::{Http, HttpError, Result};
use crate::package::Repo;

const LIST_TAGS: &str = "0014command=ls-refs\n0001001aref-prefix refs/tags/\n0000";

pub async fn tags(http: &Http, endpoints: &Endpoints, repo: &Repo) -> Result<Vec<String>> {
    let url = format!(
        "{}/{}.git/git-upload-pack",
        endpoints.host(&repo.host),
        repo.path
    );
    let request = http
        .client()
        .post(url)
        .header("git-protocol", "version=2")
        .header("content-type", "application/x-git-upload-pack-request")
        .header("accept", "application/x-git-upload-pack-result")
        .body(LIST_TAGS);
    let body = match http.send(request).await {
        Ok(response) => response.bytes().await?,
        // GitHub and GitLab ask for a login instead of admitting a repo is missing.
        Err(HttpError::Status { status, .. }) if status.as_u16() == 401 => {
            return Err(HttpError::NotFound);
        }
        Err(error) => return Err(error),
    };
    parse_refs(&body).ok_or_else(|| HttpError::Decode("malformed git reply".into()))
}

fn parse_refs(mut body: &[u8]) -> Option<Vec<String>> {
    let mut tags = Vec::new();
    while !body.is_empty() {
        let length = usize::from_str_radix(std::str::from_utf8(body.get(..4)?).ok()?, 16).ok()?;
        if length < 4 {
            // 0000, 0001 and 0002 are delimiters without payload.
            body = &body[4..];
            continue;
        }
        let line = String::from_utf8_lossy(body.get(4..length)?);
        if let Some((_, name)) = line.trim_end().split_once(' ') {
            let name = name.split(' ').next().unwrap_or(name);
            if let Some(tag) = name.strip_prefix("refs/tags/") {
                tags.push(tag.to_owned());
            }
        }
        body = &body[length..];
    }
    Some(tags)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn reads_packet_lines() {
        let sha = "a".repeat(40);
        let body: String = ["refs/tags/v1.0", "refs/tags/v2.0"]
            .iter()
            .map(|name| {
                let line = format!("{sha} {name}\n");
                format!("{:04x}{line}", line.len() + 4)
            })
            .chain(["0000".to_owned()])
            .collect();
        assert_eq!(parse_refs(body.as_bytes()).unwrap(), ["v1.0", "v2.0"]);
        assert!(parse_refs(b"<html>").is_none());
        assert!(parse_refs(b"00ffshort").is_none());
    }

    #[test]
    fn request_lengths_are_correct() {
        assert!(parse_refs(LIST_TAGS.as_bytes()).is_some());
    }
}
