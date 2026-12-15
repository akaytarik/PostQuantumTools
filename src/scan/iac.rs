//! Structured infrastructure-as-code checks that one pattern cannot express:
//! AWS load balancer listeners that terminate TLS without naming a security
//! policy. Created through Terraform, CloudFormation, the CLI or the CDK, such
//! a listener gets `ELBSecurityPolicy-2016-08` (TLS 1.0 and later, RSA key
//! transport, no TLS 1.3 and so no post-quantum key exchange); only the
//! console picks a post-quantum policy by default.

use super::finding::{Draft, finish};
use super::source::{LineIndex, snippet};
use super::{FileCtx, FileOutput};
use crate::kb::kb;
use crate::model::{Category, Confidence, Location, Operation, QuantumStatus};
use regex::Regex;
use std::sync::LazyLock;

/// The policy AWS gives an HTTPS or TLS listener created without one through
/// the API, the CLI, CloudFormation, the CDK or Terraform.
pub const ELB_API_DEFAULT: &str = "ELBSecurityPolicy-2016-08";

/// A TLS-terminating listener without a security policy.
#[derive(Debug, PartialEq)]
struct Listener {
    /// 1-based line of the protocol attribute.
    line: usize,
    protocol: String,
    resource: String,
}

/// Runs the structured IaC checks on one text file.
pub fn scan_file(file: &FileCtx<'_>) -> FileOutput {
    let mut out = FileOutput::default();
    let Some(text) = file.text else {
        return out;
    };
    let name = file.file_name.to_ascii_lowercase();
    let mut hits: Vec<(&str, Listener)> = Vec::new();
    if name.ends_with(".tf")
        && (text.contains("aws_lb_listener") || text.contains("aws_alb_listener"))
    {
        hits.extend(
            terraform_listeners(text)
                .into_iter()
                .map(|l| ("tf.aws.lb-default-ssl-policy", l)),
        );
    }
    let cfn_name = [".yaml", ".yml", ".json", ".template"]
        .iter()
        .any(|e| name.ends_with(e));
    if cfn_name && text.contains("AWS::ElasticLoadBalancingV2::Listener") {
        let listeners = if text.trim_start().starts_with('{') {
            cfn_json_listeners(text)
        } else {
            cfn_yaml_listeners(text)
        };
        hits.extend(
            listeners
                .into_iter()
                .map(|l| ("cfn.elb-default-ssl-policy", l)),
        );
    }
    if hits.is_empty() {
        return out;
    }
    let idx = LineIndex::new(text);
    let test = super::lang::is_test_path(file.path);
    for (rule, l) in hits {
        let mut d = Draft::new(
            rule,
            Category::Infrastructure,
            kb().algorithm_ref("tls", None, None),
            Operation::Configuration,
        );
        d.status = Some(QuantumStatus::Vulnerable);
        d.confidence = Confidence::High;
        d.location = Location {
            path: Some(file.path.to_string()),
            line: Some(l.line),
            column: None,
            endpoint: None,
            snippet: Some(snippet(idx.line(text, l.line))),
        };
        d.context.insert("api".into(), "AWS ELB".into());
        d.context.insert("policy".into(), ELB_API_DEFAULT.into());
        d.context.insert("protocol".into(), l.protocol);
        d.context.insert("resource".into(), l.resource);
        if test {
            d.context.insert("test".into(), "true".into());
        }
        out.findings.push(finish(d, file.lang));
    }
    super::source::apply_inline_suppressions(&mut out.findings, text);
    out
}

fn is_tls_protocol(v: &str) -> bool {
    v.eq_ignore_ascii_case("HTTPS") || v.eq_ignore_ascii_case("TLS")
}

/// HCL with the contents of strings, comments and heredocs replaced by
/// spaces (newlines and byte offsets kept), so braces can be counted.
pub(crate) fn mask_hcl(text: &str) -> Vec<u8> {
    let b = text.as_bytes();
    let mut out = b.to_vec();
    let mut i = 0;
    let blank = |out: &mut Vec<u8>, from: usize, to: usize| {
        for c in &mut out[from..to] {
            if *c != b'\n' {
                *c = b' ';
            }
        }
    };
    while i < b.len() {
        match b[i] {
            b'"' => {
                let start = i;
                i += 1;
                while i < b.len() && b[i] != b'"' && b[i] != b'\n' {
                    i += if b[i] == b'\\' { 2 } else { 1 };
                }
                i = (i + 1).min(b.len());
                blank(&mut out, start, i);
            }
            b'#' => {
                let start = i;
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
                blank(&mut out, start, i);
            }
            b'/' if b.get(i + 1) == Some(&b'/') => {
                let start = i;
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
                blank(&mut out, start, i);
            }
            b'/' if b.get(i + 1) == Some(&b'*') => {
                let start = i;
                i += 2;
                while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') {
                    i += 1;
                }
                i = (i + 2).min(b.len());
                blank(&mut out, start, i);
            }
            b'<' if b.get(i + 1) == Some(&b'<') => {
                // Heredoc: <<EOF or <<-EOF up to a line holding only the marker.
                let mut j = i + 2;
                if b.get(j) == Some(&b'-') {
                    j += 1;
                }
                let m0 = j;
                while j < b.len() && (b[j].is_ascii_alphanumeric() || b[j] == b'_') {
                    j += 1;
                }
                if j == m0 {
                    i += 2;
                    continue;
                }
                let marker = &text[m0..j];
                let start = i;
                let mut end = b.len();
                let mut pos = text[j..].find('\n').map_or(b.len(), |n| j + n + 1);
                while pos < b.len() {
                    let line_end = text[pos..].find('\n').map_or(b.len(), |n| pos + n);
                    if text[pos..line_end].trim() == marker {
                        end = line_end;
                        break;
                    }
                    pos = line_end + 1;
                }
                blank(&mut out, start, end);
                i = end;
            }
            _ => i += 1,
        }
    }
    out
}

/// `aws_lb_listener` / `aws_alb_listener` resources with protocol HTTPS or
/// TLS and no `ssl_policy` among their top-level attributes.
fn terraform_listeners(text: &str) -> Vec<Listener> {
    static START: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r#"(?m)^[ \t]*resource\s+"(?:aws_lb_listener|aws_alb_listener)"\s+"(?P<name>[^"]+)"\s*\{"#,
        )
        .unwrap()
    });
    static ATTR: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r#"^\s*(?P<k>[A-Za-z_][\w-]*)\s*=\s*(?:"(?P<s>[^"]*)"\s*(?:(?:#|//).*)?|(?P<e>\S.*?))\s*$"#,
        )
        .unwrap()
    });
    let masked = mask_hcl(text);
    let mut out = Vec::new();
    for cap in START.captures_iter(text) {
        let whole = cap.get(0).unwrap();
        // The header itself must not be inside a comment or a string.
        if masked[whole.end() - 1] != b'{' {
            continue;
        }
        let mut depth = 0i32;
        let mut line_no = text[..whole.end()].lines().count();
        let mut protocol: Option<(usize, String)> = None;
        let mut has_policy = false;
        let mut pos = whole.end();
        // The rest of the header line, then the body line by line.
        let mut first = true;
        while pos < text.len() {
            let end = text[pos..].find('\n').map_or(text.len(), |n| pos + n);
            let line = &text[pos..end];
            if !first
                && depth == 0
                && !masked[pos..end].iter().all(|b| b.is_ascii_whitespace())
                && let Some(a) = ATTR.captures(line)
            {
                match &a["k"] {
                    "protocol" => {
                        if let Some(s) = a.name("s")
                            && masked[pos..end].contains(&b'=')
                        {
                            protocol = Some((line_no, s.as_str().to_string()));
                        }
                    }
                    "ssl_policy" if masked[pos..end].contains(&b'=') => {
                        has_policy = true;
                    }
                    _ => {}
                }
            }
            let mut closed = false;
            for &c in &masked[pos..end] {
                match c {
                    b'{' => depth += 1,
                    b'}' => {
                        depth -= 1;
                        if depth < 0 {
                            closed = true;
                            break;
                        }
                    }
                    _ => {}
                }
            }
            if closed {
                break;
            }
            first = false;
            pos = end + 1;
            line_no += 1;
        }
        if let Some((line, p)) = protocol
            && is_tls_protocol(&p)
            && !has_policy
        {
            out.push(Listener {
                line,
                protocol: p.to_ascii_uppercase(),
                resource: cap["name"].to_string(),
            });
        }
    }
    out
}

fn indent(line: &str) -> usize {
    line.len() - line.trim_start_matches(' ').len()
}

fn yaml_value(v: &str) -> &str {
    let v = v.split(" #").next().unwrap_or(v).trim();
    v.trim_matches(|c| c == '"' || c == '\'')
}

/// Listener resources of a CloudFormation YAML template with `Protocol`
/// HTTPS or TLS and no `SslPolicy`.
fn cfn_yaml_listeners(text: &str) -> Vec<Listener> {
    static KEY: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^(?P<i> *)(?P<k>[A-Za-z0-9_]+):\s*(?P<v>.*)$").unwrap());
    let lines: Vec<&str> = text.lines().collect();
    let content = |l: &str| !l.trim().is_empty() && !l.trim_start().starts_with('#');
    let mut out = Vec::new();
    for (t, line) in lines.iter().enumerate() {
        let Some(c) = KEY.captures(line) else {
            continue;
        };
        if &c["k"] != "Type" || yaml_value(&c["v"]) != "AWS::ElasticLoadBalancingV2::Listener" {
            continue;
        }
        let body = c["i"].len();
        // The resource's key is the closest line above with less indentation.
        let Some(key) = (0..t)
            .rev()
            .find(|&j| content(lines[j]) && indent(lines[j]) < body)
        else {
            continue;
        };
        let resource = lines[key].trim().trim_end_matches(':').to_string();
        let end = (key + 1..lines.len())
            .find(|&j| content(lines[j]) && indent(lines[j]) <= indent(lines[key]))
            .unwrap_or(lines.len());
        let Some(props) = (key + 1..end).find(|&j| {
            indent(lines[j]) == body && lines[j].trim_start().starts_with("Properties:")
        }) else {
            continue;
        };
        let prop_end = (props + 1..end)
            .find(|&j| content(lines[j]) && indent(lines[j]) <= body)
            .unwrap_or(end);
        let Some(level) = (props + 1..prop_end)
            .find(|&j| content(lines[j]))
            .map(|j| indent(lines[j]))
        else {
            continue;
        };
        let mut protocol = None;
        let mut has_policy = false;
        for (j, l) in lines.iter().enumerate().take(prop_end).skip(props + 1) {
            if indent(l) != level {
                continue;
            }
            let Some(p) = KEY.captures(l) else { continue };
            match &p["k"] {
                "Protocol" => protocol = Some((j + 1, yaml_value(&p["v"]).to_string())),
                "SslPolicy" => has_policy = true,
                _ => {}
            }
        }
        if let Some((line, p)) = protocol
            && is_tls_protocol(&p)
            && !has_policy
        {
            out.push(Listener {
                line,
                protocol: p.to_ascii_uppercase(),
                resource,
            });
        }
    }
    out
}

/// The same for a JSON template.
fn cfn_json_listeners(text: &str) -> Vec<Listener> {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(text) else {
        return Vec::new();
    };
    let Some(resources) = v.get("Resources").and_then(|r| r.as_object()) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (name, r) in resources {
        if r.get("Type").and_then(|t| t.as_str()) != Some("AWS::ElasticLoadBalancingV2::Listener") {
            continue;
        }
        let props = r.get("Properties");
        let Some(p) = props
            .and_then(|p| p.get("Protocol"))
            .and_then(|p| p.as_str())
        else {
            continue;
        };
        if !is_tls_protocol(p) || props.and_then(|p| p.get("SslPolicy")).is_some() {
            continue;
        }
        // The `"Protocol"` key after the resource's name, for the line.
        let key = format!("\"{name}\"");
        let at = text
            .find(&key)
            .map(|k| text[k..].find("\"Protocol\"").map_or(k, |n| k + n))
            .unwrap_or(0);
        out.push(Listener {
            line: text[..at].matches('\n').count() + 1,
            protocol: p.to_ascii_uppercase(),
            resource: name.clone(),
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terraform_listeners_without_a_policy() {
        let tf = r#"
resource "aws_lb_listener" "web" {
  load_balancer_arn = aws_lb.web.arn
  port              = 443
  protocol          = "HTTPS" # terminates TLS
  certificate_arn   = aws_acm_certificate.web.arn
  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.web.arn
  }
}

resource "aws_lb_listener" "pinned" {
  protocol   = "HTTPS"
  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"
}

resource "aws_alb_listener" "grpc" {
  description = "a { brace } in a string"
  protocol    = "tls"
  tags = {
    ssl_policy = "only a tag"
  }
}

resource "aws_lb_listener" "plain" {
  protocol = "HTTP"
}

resource "aws_lb_listener" "variable" {
  protocol = var.listener_protocol
}

# resource "aws_lb_listener" "commented" {
#   protocol = "HTTPS"
# }

resource "aws_lb_listener" "heredoc" {
  policy_doc = <<EOF
{ "protocol": "x" } }
EOF
  protocol = "HTTPS"
  ssl_policy = var.policy
}
"#;
        let got = terraform_listeners(tf);
        assert_eq!(
            got,
            vec![
                Listener {
                    line: 5,
                    protocol: "HTTPS".into(),
                    resource: "web".into()
                },
                Listener {
                    line: 20,
                    protocol: "TLS".into(),
                    resource: "grpc".into()
                },
            ]
        );
    }

    #[test]
    fn cloudformation_listeners_without_a_policy() {
        let yaml = "AWSTemplateFormatVersion: '2010-09-09'
Resources:
  HttpsListener:
    Type: AWS::ElasticLoadBalancingV2::Listener
    Properties:
      LoadBalancerArn: !Ref LoadBalancer
      Port: 443
      Protocol: HTTPS
      Certificates:
        - CertificateArn: !Ref Certificate
  Pinned:
    Properties:
      Protocol: TLS
      SslPolicy: ELBSecurityPolicy-TLS13-1-3-PQ-2025-09
    Type: 'AWS::ElasticLoadBalancingV2::Listener'
  Nlb:
    Properties:
      # SslPolicy: commented out
      Protocol: \"TLS\"
      DefaultActions:
        - SslPolicy: not a property of the listener
    Type: \"AWS::ElasticLoadBalancingV2::Listener\"
  Plain:
    Type: AWS::ElasticLoadBalancingV2::Listener
    Properties:
      Protocol: HTTP
";
        let got = cfn_yaml_listeners(yaml);
        assert_eq!(
            got.iter()
                .map(|l| (l.line, l.resource.as_str(), l.protocol.as_str()))
                .collect::<Vec<_>>(),
            vec![(8, "HttpsListener", "HTTPS"), (19, "Nlb", "TLS")]
        );
        let json = r#"{
  "Resources": {
    "Listener": {
      "Type": "AWS::ElasticLoadBalancingV2::Listener",
      "Properties": {
        "Port": 443,
        "Protocol": "HTTPS"
      }
    },
    "Pinned": {
      "Type": "AWS::ElasticLoadBalancingV2::Listener",
      "Properties": { "Protocol": "HTTPS", "SslPolicy": "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09" }
    }
  }
}"#;
        let got = cfn_json_listeners(json);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].line, 7);
        assert_eq!(got[0].resource, "Listener");
    }
}
