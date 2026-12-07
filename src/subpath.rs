//! Sub-path adaptation ("子路径适配"): lets a location such as `/abc` front an
//! arbitrary web app that knows nothing about the prefix (nginx's
//! `proxy_pass` + `proxy_redirect` + `proxy_cookie_path` + `sub_filter`).
//!
//! * `basic`:   `/abc` -> `/abc/` redirect, `Location` and `Set-Cookie Path` rewriting.
//! * `rewrite`: additionally rewrites root-relative URLs in HTML/CSS (optionally JS)
//!   bodies and can inject a small runtime shim for `fetch`/XHR/WebSocket/...

use crate::routes::Location;

/// Largest response body that is buffered for rewriting.
pub const MAX_REWRITE_BYTES: usize = 5 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct SubPath {
    /// Public prefix without trailing slash, e.g. `/abc`.
    pub prefix: String,
    /// Prefix the upstream sees (`rewrite_prefix`, without trailing slash, may be empty).
    pub up_prefix: String,
    pub up_host: String,
    pub up_port: u16,
    /// Rewrite response bodies (mode `rewrite`).
    pub rewrite: bool,
    /// Inject the runtime shim into HTML.
    pub shim: bool,
    /// Also rewrite string literals in JavaScript files.
    pub js: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Html,
    Css,
    Js,
}

impl SubPath {
    pub fn from_location(l: &Location) -> Option<Self> {
        let mode = l.subpath.as_str();
        if mode != "basic" && mode != "rewrite" {
            return None;
        }
        let prefix = l.path.trim_end_matches('/').to_string();
        if prefix.is_empty() {
            return None;
        }
        let rewrite = mode == "rewrite";
        Some(Self {
            prefix,
            up_prefix: l.rewrite_prefix.trim().trim_end_matches('/').to_string(),
            up_host: l.forward_host.clone(),
            up_port: l.forward_port,
            rewrite,
            shim: rewrite && l.subpath_shim,
            js: rewrite && l.subpath_js,
        })
    }

    /// Map a root-relative path (`/x?y`, must start with a single `/`) from the
    /// upstream's namespace into the public one.
    pub fn map_path(&self, p: &str) -> String {
        if is_under(p, &self.prefix) {
            return p.to_string(); // already carries the public prefix
        }
        let rest = if !self.up_prefix.is_empty() && is_under(p, &self.up_prefix) {
            &p[self.up_prefix.len()..]
        } else {
            p
        };
        if rest.is_empty() || rest.starts_with('?') || rest.starts_with('#') {
            format!("{}/{}", self.prefix, rest)
        } else {
            format!("{}{}", self.prefix, rest)
        }
    }

    /// Rewrite a `Location` header value. `req_host` is the client's `Host` header.
    pub fn rewrite_location(&self, v: &str, req_host: &str, is_tls: bool) -> Option<String> {
        let v = v.trim();
        if v.starts_with('/') && !v.starts_with("//") {
            return Some(self.map_path(v));
        }
        let rest = v
            .strip_prefix("http://")
            .or_else(|| v.strip_prefix("https://"))
            .or_else(|| {
                let l = v.get(..8)?;
                l.eq_ignore_ascii_case("https://").then(|| &v[8..])
            })?;
        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let (auth, path) = rest.split_at(end);
        let a = auth.to_ascii_lowercase();
        let up = format!("{}:{}", self.up_host.to_ascii_lowercase(), self.up_port);
        let up_bare = self.up_host.to_ascii_lowercase();
        let is_up = a == up || (a == up_bare && (self.up_port == 80 || self.up_port == 443));
        if !(is_up || a == req_host.to_ascii_lowercase()) {
            return None;
        }
        let path = if path.is_empty() {
            "/".to_string()
        } else if path.starts_with('/') {
            path.to_string()
        } else {
            format!("/{path}")
        };
        let scheme = if is_tls { "https" } else { "http" };
        Some(format!("{scheme}://{req_host}{}", self.map_path(&path)))
    }

    /// Rewrite the `Path=` attribute of a `Set-Cookie` value.
    pub fn rewrite_set_cookie(&self, v: &str) -> String {
        v.split(';')
            .map(|seg| {
                let t = seg.trim_start();
                if t.len() >= 5 && t[..5].eq_ignore_ascii_case("path=") {
                    let val = t[5..].trim();
                    if val.starts_with('/') && !val.starts_with("//") {
                        let lead = &seg[..seg.len() - t.len()];
                        return format!("{lead}Path={}", self.map_path(val));
                    }
                }
                seg.to_string()
            })
            .collect::<Vec<_>>()
            .join(";")
    }

    /// Rewrite a text body. Returns the input unchanged when it is not valid UTF-8.
    pub fn rewrite_body(&self, kind: Kind, input: &[u8]) -> Vec<u8> {
        let Ok(s) = std::str::from_utf8(input) else { return input.to_vec() };
        let mut out = self.rewrite_text(kind, s);
        if kind == Kind::Html && self.shim {
            out = self.inject_shim(out);
        }
        out.into_bytes()
    }

    fn inject_shim(&self, html: String) -> String {
        let script = format!("<script data-gw-subpath>{}</script>", SHIM.replace("__P__", &js_str(&self.prefix)));
        let lower = html.to_ascii_lowercase();
        let pos = lower
            .find("<head")
            .and_then(|i| lower[i..].find('>').map(|j| i + j + 1))
            .or_else(|| lower.find("<html").and_then(|i| lower[i..].find('>').map(|j| i + j + 1)))
            .unwrap_or(0);
        let mut out = String::with_capacity(html.len() + script.len());
        out.push_str(&html[..pos]);
        out.push_str(&script);
        out.push_str(&html[pos..]);
        out
    }

    fn rewrite_text(&self, kind: Kind, s: &str) -> String {
        let b = s.as_bytes();
        let mut out = String::with_capacity(s.len() + 128);
        let mut last = 0usize;
        let mut i = 0usize;
        while i < b.len() {
            let c = b[i];
            let hit: Option<(usize, usize, bool)> = match kind {
                Kind::Js => self.js_literal(b, i),
                _ => match c {
                    b'(' if i >= 3 && b[i - 3..i].eq_ignore_ascii_case(b"url") => css_url_value(b, i + 1).map(|(a, e)| (a, e, false)),
                    b'@' if starts_ci(b, i, b"@import") => import_value(b, i + 7).map(|(a, e)| (a, e, false)),
                    b'=' if kind == Kind::Html => self.attr_value(b, i),
                    _ => None,
                },
            };
            match hit {
                Some((start, end, srcset)) if start >= last && end > start => {
                    out.push_str(&s[last..start]);
                    let val = &s[start..end];
                    if srcset {
                        self.map_srcset(&mut out, val);
                    } else {
                        out.push_str(&self.map_path(val));
                    }
                    last = end;
                    i = if kind == Kind::Js { end + 1 } else { end };
                }
                _ => i += 1,
            }
        }
        out.push_str(&s[last..]);
        out
    }

    /// `b[eq]` is `=`; returns the value range when the attribute is URL-bearing
    /// and the value is root-relative (or a srcset list).
    fn attr_value(&self, b: &[u8], eq: usize) -> Option<(usize, usize, bool)> {
        let mut k = eq;
        while k > 0 && b[k - 1].is_ascii_whitespace() {
            k -= 1;
        }
        let name_end = k;
        while k > 0 && (b[k - 1].is_ascii_alphanumeric() || b[k - 1] == b'-' || b[k - 1] == b':' || b[k - 1] == b'_') {
            k -= 1;
        }
        if k == name_end || (k > 0 && !(b[k - 1].is_ascii_whitespace() || b[k - 1] == b'"' || b[k - 1] == b'\'' || b[k - 1] == b';')) {
            return None;
        }
        let name = std::str::from_utf8(&b[k..name_end]).ok()?.to_ascii_lowercase();
        const URL_ATTRS: &[&str] = &[
            "href", "src", "action", "poster", "data-src", "data-href", "data-url", "formaction", "background", "cite",
            "longdesc", "manifest", "ping", "xlink:href", "url",
        ];
        let is_srcset = name == "srcset" || name == "data-srcset";
        if !is_srcset && !URL_ATTRS.contains(&name.as_str()) {
            return None;
        }
        let mut j = eq + 1;
        while j < b.len() && b[j].is_ascii_whitespace() {
            j += 1;
        }
        let quote = match b.get(j) {
            Some(&q @ (b'"' | b'\'')) => {
                j += 1;
                Some(q)
            }
            _ => None,
        };
        let start = j;
        if is_srcset {
            let mut e = start;
            while e < b.len() && Some(b[e]) != quote && !(quote.is_none() && (b[e].is_ascii_whitespace() || b[e] == b'>')) {
                e += 1;
            }
            return Some((start, e, true));
        }
        if b.get(start) != Some(&b'/') || b.get(start + 1) == Some(&b'/') {
            return None;
        }
        let mut e = start;
        while e < b.len() {
            let ch = b[e];
            let stop = match quote {
                Some(q) => ch == q || ch == b'\n',
                None => ch.is_ascii_whitespace() || ch == b'>' || ch == b'"' || ch == b'\'',
            };
            if stop {
                break;
            }
            e += 1;
        }
        Some((start, e, false))
    }

    fn map_srcset(&self, out: &mut String, val: &str) {
        let mut first = true;
        for entry in val.split(',') {
            if !first {
                out.push(',');
            }
            first = false;
            let t = entry.trim_start();
            let lead = &entry[..entry.len() - t.len()];
            out.push_str(lead);
            let url_end = t.find(char::is_whitespace).unwrap_or(t.len());
            let (url, rest) = t.split_at(url_end);
            if url.starts_with('/') && !url.starts_with("//") {
                out.push_str(&self.map_path(url));
            } else {
                out.push_str(url);
            }
            out.push_str(rest);
        }
    }

    /// JavaScript string literal such as `"/api/users"`.
    fn js_literal(&self, b: &[u8], i: usize) -> Option<(usize, usize, bool)> {
        let q = b[i];
        if q != b'"' && q != b'\'' && q != b'`' {
            return None;
        }
        let start = i + 1;
        if b.get(start) != Some(&b'/') {
            return None;
        }
        let nx = *b.get(start + 1)?;
        if !(nx.is_ascii_alphanumeric() || nx == b'_' || nx == b'-' || nx == b'.') {
            return None;
        }
        let mut e = start;
        while e < b.len() && e - start < 400 {
            let ch = b[e];
            if ch == q {
                return Some((start, e, false));
            }
            if q == b'`' && ch == b'$' {
                // template literal: `/api/${id}` -> rewrite the static prefix
                return Some((start, e, false));
            }
            if ch.is_ascii_whitespace() || ch == b'\\' || ch == b'<' || ch == b'$' || ch == b'{' {
                return None;
            }
            e += 1;
        }
        None
    }
}

fn is_under(p: &str, prefix: &str) -> bool {
    p.strip_prefix(prefix).is_some_and(|r| r.is_empty() || r.starts_with(['/', '?', '#']))
}

fn starts_ci(b: &[u8], i: usize, pat: &[u8]) -> bool {
    b.len() >= i + pat.len() && b[i..i + pat.len()].eq_ignore_ascii_case(pat)
}

/// Value of `url(` at `b[from..]`; only root-relative values are returned.
fn css_url_value(b: &[u8], from: usize) -> Option<(usize, usize)> {
    let mut j = from;
    while j < b.len() && b[j].is_ascii_whitespace() {
        j += 1;
    }
    let quote = match b.get(j) {
        Some(&q @ (b'"' | b'\'')) => {
            j += 1;
            Some(q)
        }
        _ => None,
    };
    if b.get(j) != Some(&b'/') || b.get(j + 1) == Some(&b'/') {
        return None;
    }
    let start = j;
    while j < b.len() {
        let ch = b[j];
        let stop = match quote {
            Some(q) => ch == q || ch == b'\n',
            None => ch == b')' || ch.is_ascii_whitespace() || ch == b'"' || ch == b'\'',
        };
        if stop {
            break;
        }
        j += 1;
    }
    Some((start, j))
}

/// Value of `@import "/x.css"`.
fn import_value(b: &[u8], from: usize) -> Option<(usize, usize)> {
    let mut j = from;
    while j < b.len() && b[j].is_ascii_whitespace() {
        j += 1;
    }
    let q = *b.get(j)?;
    if q != b'"' && q != b'\'' {
        return None;
    }
    j += 1;
    if b.get(j) != Some(&b'/') || b.get(j + 1) == Some(&b'/') {
        return None;
    }
    let start = j;
    while j < b.len() && b[j] != q && b[j] != b'\n' {
        j += 1;
    }
    Some((start, j))
}

/// Pick the body rewriter for a `Content-Type`; `None` = leave untouched.
pub fn kind_for(content_type: &str, js: bool) -> Option<Kind> {
    let ct = content_type.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    match ct.as_str() {
        "text/html" | "application/xhtml+xml" => Some(Kind::Html),
        "text/css" => Some(Kind::Css),
        "application/javascript" | "text/javascript" | "application/x-javascript" | "application/ecmascript" | "text/ecmascript"
            if js =>
        {
            Some(Kind::Js)
        }
        _ => None,
    }
}

/// JSON-ish string literal that is also safe inside an inline `<script>`.
fn js_str(s: &str) -> String {
    let mut o = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '<' => o.push_str("\\u003c"),
            '>' => o.push_str("\\u003e"),
            '&' => o.push_str("\\u0026"),
            c if c.is_control() => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

/// Runtime shim: prefixes root-relative URLs created dynamically in the browser.
const SHIM: &str = r#"(function(P){
function u1(p){return p===P||p.indexOf(P+'/')===0||p.indexOf(P+'?')===0||p.indexOf(P+'#')===0}
function f(u){
 if(typeof u!=='string')return u;
 if(u.charCodeAt(0)===47&&u.charCodeAt(1)!==47)return u1(u)?u:P+u;
 var O=location.origin;
 if(u.indexOf(O+'/')===0){var p=u.slice(O.length);if(p.charCodeAt(1)!==47&&!u1(p))return O+P+p}
 return u}
function w(u){
 if(typeof u!=='string')return u;
 var m=/^(wss?:)\/\/([^\/?#]*)(.*)$/i.exec(u);
 if(m&&m[2].toLowerCase()===location.host.toLowerCase()){var p=m[3]||'/';if(p.charAt(0)!=='/')p='/'+p;return m[1]+'//'+m[2]+(u1(p)?p:P+p)}
 return f(u)}
try{var F=window.fetch;if(F)window.fetch=function(i,n){
 if(typeof i==='string')i=f(i);
 else if(typeof Request!=='undefined'&&i instanceof Request){var nu=f(i.url);if(nu!==i.url)i=new Request(nu,i)}
 return F.call(this,i,n)}}catch(e){}
try{var XO=XMLHttpRequest.prototype.open;XMLHttpRequest.prototype.open=function(m,u){
 var a=[].slice.call(arguments);a[1]=f(typeof u==='string'?u:(u&&u.href)||u);return XO.apply(this,a)}}catch(e){}
try{['pushState','replaceState'].forEach(function(k){var o=history[k];history[k]=function(s,t,u){return o.call(this,s,t,typeof u==='string'?f(u):u)}})}catch(e){}
try{var WO=window.open;window.open=function(u){var a=[].slice.call(arguments);a[0]=f(u);return WO.apply(this,a)}}catch(e){}
try{var WS=window.WebSocket;if(WS){var W=function(u,p){return p===undefined?new WS(w(u)):new WS(w(u),p)};W.prototype=WS.prototype;
 ['CONNECTING','OPEN','CLOSING','CLOSED'].forEach(function(k){W[k]=WS[k]});window.WebSocket=W}}catch(e){}
try{var ES=window.EventSource;if(ES){var E=function(u,c){return new ES(f(u),c)};E.prototype=ES.prototype;window.EventSource=E}}catch(e){}
try{if(navigator.sendBeacon){var SB=navigator.sendBeacon;navigator.sendBeacon=function(u,d){return SB.call(this,f(u),d)}}}catch(e){}
try{var SA=Element.prototype.setAttribute;Element.prototype.setAttribute=function(n,v){
 if(typeof v==='string'){var l=String(n).toLowerCase();if(l==='href'||l==='src'||l==='action'||l==='poster'||l==='formaction')v=f(v)}
 return SA.call(this,n,v)}}catch(e){}
[['HTMLAnchorElement','href'],['HTMLAreaElement','href'],['HTMLLinkElement','href'],['HTMLScriptElement','src'],
 ['HTMLImageElement','src'],['HTMLIFrameElement','src'],['HTMLSourceElement','src'],['HTMLMediaElement','src'],
 ['HTMLEmbedElement','src'],['HTMLFormElement','action']].forEach(function(e){
 try{var C=window[e[0]];if(!C)return;var d=Object.getOwnPropertyDescriptor(C.prototype,e[1]);
 if(d&&d.set)Object.defineProperty(C.prototype,e[1],{get:d.get,set:function(v){d.set.call(this,f(v))},configurable:true,enumerable:d.enumerable})}catch(x){}});
})(__P__);"#;

#[cfg(test)]
mod tests {
    use super::*;

    fn sp(up_prefix: &str, rewrite: bool, shim: bool, js: bool) -> SubPath {
        SubPath {
            prefix: "/abc".into(),
            up_prefix: up_prefix.into(),
            up_host: "127.0.0.1".into(),
            up_port: 8080,
            rewrite,
            shim,
            js,
        }
    }

    #[test]
    fn maps_paths() {
        let s = sp("", true, false, false);
        assert_eq!(s.map_path("/x"), "/abc/x");
        assert_eq!(s.map_path("/"), "/abc/");
        assert_eq!(s.map_path("/x?a=1"), "/abc/x?a=1");
        assert_eq!(s.map_path("/abc/x"), "/abc/x");
        assert_eq!(s.map_path("/abcd"), "/abc/abcd");
        let v = sp("/v2", true, false, false);
        assert_eq!(v.map_path("/v2/x"), "/abc/x");
        assert_eq!(v.map_path("/y"), "/abc/y");
    }

    #[test]
    fn rewrites_location() {
        let s = sp("", false, false, false);
        assert_eq!(s.rewrite_location("/login", "d.com", true).unwrap(), "/abc/login");
        assert_eq!(
            s.rewrite_location("http://127.0.0.1:8080/login?a=1", "d.com", true).unwrap(),
            "https://d.com/abc/login?a=1"
        );
        assert_eq!(s.rewrite_location("https://d.com/x", "d.com", true).unwrap(), "https://d.com/abc/x");
        assert!(s.rewrite_location("https://other.com/x", "d.com", true).is_none());
        assert!(s.rewrite_location("//cdn.com/x", "d.com", true).is_none());
    }

    #[test]
    fn rewrites_cookie_path() {
        let s = sp("", false, false, false);
        assert_eq!(s.rewrite_set_cookie("sid=1; Path=/; HttpOnly"), "sid=1; Path=/abc/; HttpOnly");
        assert_eq!(s.rewrite_set_cookie("a=b; path=/x"), "a=b; Path=/abc/x");
        assert_eq!(s.rewrite_set_cookie("a=b"), "a=b");
    }

    #[test]
    fn rewrites_html_and_css() {
        let s = sp("", true, false, false);
        let h = r#"<a href="/x">1</a><img src='/i.png' srcset="/a.png 1x, /b.png 2x"><a href="//cdn/x"><a href="y"><form action=/post><meta http-equiv="refresh" content="0;url=/z"><div style="background:url(/bg.png)"><a href="/abc/ok">"#;
        let o = String::from_utf8(s.rewrite_body(Kind::Html, h.as_bytes())).unwrap();
        assert!(o.contains(r#"href="/abc/x""#), "{o}");
        assert!(o.contains(r#"src='/abc/i.png'"#));
        assert!(o.contains(r#"srcset="/abc/a.png 1x, /abc/b.png 2x""#));
        assert!(o.contains(r#"href="//cdn/x""#));
        assert!(o.contains(r#"href="y""#));
        assert!(o.contains("action=/abc/post"));
        assert!(o.contains("url=/abc/z"));
        assert!(o.contains("url(/abc/bg.png)"));
        assert!(o.contains(r#"href="/abc/ok""#) && !o.contains("/abc/abc"));
        let c = String::from_utf8(s.rewrite_body(Kind::Css, b"@import '/a.css'; a{background:url('/b.png')} b{background:url(data:x)}")).unwrap();
        assert!(c.contains("@import '/abc/a.css'") && c.contains("url('/abc/b.png')") && c.contains("url(data:x)"));
    }

    #[test]
    fn rewrites_js_literals_and_injects_shim() {
        let s = sp("", true, true, true);
        let j = String::from_utf8(s.rewrite_body(Kind::Js, br#"fetch("/api/u");var a="/";var b='/static/x.js';var c="a b";x.split("/")"#)).unwrap();
        assert!(j.contains(r#"fetch("/abc/api/u")"#) && j.contains(r#"'/abc/static/x.js'"#) && j.contains(r#"="/";"#) && j.contains(r#"split("/")"#), "{j}");
        let h = String::from_utf8(s.rewrite_body(Kind::Html, b"<html><head><title>t</title></head><body></body></html>")).unwrap();
        assert!(h.starts_with("<html><head><script data-gw-subpath>"));
        assert!(h.contains("})(\"/abc\");"));
    }

    #[test]
    fn leaves_non_utf8_alone() {
        let s = sp("", true, true, false);
        let raw = vec![0xff, 0xfe, b'/'];
        assert_eq!(s.rewrite_body(Kind::Html, &raw), raw);
    }
}
