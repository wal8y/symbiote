use std::time::Duration;

use lettre::message::header::ContentType;
use lettre::message::{Attachment as MailAttachment, Mailbox, MultiPart, SinglePart};
use lettre::transport::smtp::authentication::Credentials;
use lettre::transport::smtp::client::{Tls, TlsParameters};
use lettre::{AsyncSmtpTransport, AsyncTransport, Tokio1Executor};

use super::transport::{resolve_host, Outcome};
use super::Attachment;

pub struct Smtp<'a> {
    pub host: &'a str,
    pub port: u16,
    pub security: &'a str,
    pub username: &'a str,
    pub password: &'a str,
    pub from: &'a str,
    pub to: &'a str,
    pub allow_private: bool,
}

pub struct Mail<'a> {
    pub subject: &'a str,
    pub text: &'a str,
    pub html: Option<&'a str>,
    pub attachments: &'a [Attachment],
}

pub const MAX_ATTACHMENT_BYTES: usize = 15 * 1024 * 1024;

pub fn recipients(list: &str) -> Result<Vec<Mailbox>, String> {
    let out: Vec<Mailbox> = list
        .split([',', ';', '\n'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .take(50)
        .map(|s| s.parse::<Mailbox>().map_err(|_| format!("{s} is not a valid address")))
        .collect::<Result<_, _>>()?;
    if out.is_empty() {
        return Err("at least one recipient is required".into());
    }
    Ok(out)
}

pub fn build(smtp: &Smtp<'_>, mail: &Mail<'_>) -> Result<lettre::Message, String> {
    let from: Mailbox = smtp.from.trim().parse().map_err(|_| format!("{} is not a valid sender", smtp.from))?;
    let mut builder = lettre::Message::builder().from(from).subject(mail.subject.chars().filter(|c| !c.is_control()).take(250).collect::<String>());
    for to in recipients(smtp.to)? {
        builder = builder.to(to);
    }
    builder = builder.header(lettre::message::header::UserAgent::from("Symbiote".to_string()));
    let alternative = match mail.html {
        Some(html) => MultiPart::alternative().singlepart(SinglePart::plain(mail.text.to_string())).singlepart(SinglePart::html(html.to_string())),
        None => MultiPart::alternative().singlepart(SinglePart::plain(mail.text.to_string())),
    };
    let total: usize = mail.attachments.iter().map(|a| a.bytes.len()).sum();
    if total > MAX_ATTACHMENT_BYTES {
        return Err(format!("attachments are {total} bytes; the limit is {MAX_ATTACHMENT_BYTES}"));
    }
    let body = if mail.attachments.is_empty() {
        alternative
    } else {
        let mut mixed = MultiPart::mixed().multipart(alternative);
        for a in mail.attachments {
            let kind = ContentType::parse(&a.content_type).unwrap_or(ContentType::parse("application/octet-stream").map_err(|e| e.to_string())?);
            let name: String = a.filename.chars().filter(|c| !c.is_control() && *c != '/' && *c != '\\').take(120).collect();
            mixed = mixed.singlepart(MailAttachment::new(if name.is_empty() { "attachment".into() } else { name }).body(a.bytes.clone(), kind));
        }
        mixed
    };
    builder.multipart(body).map_err(|e| e.to_string())
}

pub async fn send(smtp: &Smtp<'_>, mail: &Mail<'_>) -> Outcome {
    let message = match build(smtp, mail) {
        Ok(m) => m,
        Err(err) => return Outcome::failed(err, false),
    };
    let host = smtp.host.trim();
    let addr = match resolve_host(host, smtp.port, smtp.allow_private).await {
        Ok(a) => a,
        Err(err) => return Outcome::failed(err, false),
    };
    let tls_params = match TlsParameters::new(host.to_string()) {
        Ok(p) => p,
        Err(err) => return Outcome::failed(format!("TLS setup: {err}"), false),
    };
    let tls = match smtp.security {
        "tls" => Tls::Wrapper(tls_params),
        "none" => Tls::None,
        "opportunistic" => Tls::Opportunistic(tls_params),
        _ => Tls::Required(tls_params),
    };
    let mut builder = AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(addr.ip().to_string()).port(addr.port()).tls(tls).timeout(Some(Duration::from_secs(15)));
    if !smtp.username.is_empty() {
        builder = builder.credentials(Credentials::new(smtp.username.to_string(), smtp.password.to_string()));
    }
    let transport = builder.build();
    match transport.send(message).await {
        Ok(response) => Outcome::sent(Some(response.code().into())),
        Err(err) => {
            let retry = err.is_transient() || err.is_timeout() || !err.is_permanent();
            Outcome::failed(format!("SMTP {host}: {err}"), retry)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn smtp<'a>() -> Smtp<'a> {
        Smtp { host: "mail.example", port: 587, security: "starttls", username: "", password: "", from: "Symbiote <soc@example.com>", to: "a@example.com, b@example.com", allow_private: false }
    }

    #[test]
    fn builds_html_text_and_attachments() {
        let att = [Attachment { filename: "report.pdf".into(), content_type: "application/pdf".into(), bytes: b"%PDF-1.4 test".to_vec() }];
        let msg = build(&smtp(), &Mail { subject: "Weekly\nreport", text: "plain body", html: Some("<b>html body</b>"), attachments: &att }).unwrap_or_else(|e| unreachable!("{e}"));
        let raw = String::from_utf8_lossy(&msg.formatted()).to_string();
        assert!(raw.contains("Subject: Weeklyreport"));
        assert!(raw.contains("To: a@example.com, b@example.com"));
        assert!(raw.contains("multipart/mixed"));
        assert!(raw.contains("multipart/alternative"));
        assert!(raw.contains("text/html"));
        assert!(raw.contains("filename=\"report.pdf\""));
        assert!(raw.contains("Content-Type: application/pdf"));
    }

    #[test]
    fn rejects_bad_recipients() {
        assert!(recipients("not an address").is_err());
        assert!(recipients(" , ").is_err());
        assert_eq!(recipients("x@y.z;w@y.z").map(|v| v.len()).unwrap_or(0), 2);
    }
}
