//! Bearer token 认证（Authorization: Bearer <token>）
//!
//! RFC 9110 §11.6.2。服务端配置 token 后，CONNECT / CONNECT-UDP 请求必须
//! 携带正确的 Authorization 头，否则返回 407 Proxy Authentication Required
//! （代理网关语义，比 401 更贴合 MASQUE 作为代理的定位）。

use http::header::HeaderValue;

/// 构造 Authorization 头的值
pub fn bearer_header(token: &str) -> HeaderValue {
    HeaderValue::from_str(&format!("Bearer {token}")).expect("token 含非法字符")
}

/// 校验请求的 Authorization 头是否匹配期望 token
///
/// - `header`: 请求中的 Authorization 头（可能缺失）
/// - `expected`: 服务端配置的 token
///
/// 使用逐字节异或累积比较，避免按长度/前缀提前短路带来的时序侧信道。
pub fn verify(header: Option<&HeaderValue>, expected: &str) -> bool {
    let Some(v) = header else { return false };
    let Ok(s) = v.to_str() else { return false };
    // scheme 大小写不敏感（RFC 9110），形如 "Bearer <token>"
    let Some((scheme, rest)) = s.split_once(' ') else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("bearer") {
        return false;
    }
    let rest = rest.trim();
    let a = rest.as_bytes();
    let b = expected.as_bytes();
    let mut diff = (a.len() ^ b.len()) as u8;
    for i in 0..a.len().min(b.len()) {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// 407 拒绝响应
pub fn proxy_auth_required() -> http::Response<()> {
    http::Response::builder()
        .status(http::StatusCode::PROXY_AUTHENTICATION_REQUIRED)
        .header("proxy-authenticate", "Bearer")
        .body(())
        .unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_verify_ok() {
        let h = bearer_header("secret-token");
        assert!(verify(Some(&h), "secret-token"));
    }

    #[test]
    fn test_verify_wrong_token() {
        let h = bearer_header("wrong");
        assert!(!verify(Some(&h), "secret-token"));
    }

    #[test]
    fn test_verify_missing() {
        assert!(!verify(None, "secret-token"));
    }

    #[test]
    fn test_verify_case_insensitive_scheme() {
        let h = HeaderValue::from_str("BEARER secret-token").unwrap();
        assert!(verify(Some(&h), "secret-token"));
    }

    #[test]
    fn test_verify_non_bearer_scheme() {
        let h = HeaderValue::from_str("Basic dXNlcjpwYXNz").unwrap();
        assert!(!verify(Some(&h), "dXNlcjpwYXNz"));
    }
}
