//! RFC 2136 records → `ForwardUpdateRequest` parts (§2.4 prerequisites, §2.5 operations). Only
//! hickory-proto and the proto types: the fuzz target `update_decode` includes this file as is.

use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType};
use magic_dns_proto::v1::{
    Record as ProtoRecord, UpdateOp, UpdatePrerequisite, update_op::Kind as OpKind,
    update_prerequisite::Kind as PrereqKind,
};

pub fn lower(name: &Name) -> String {
    name.to_lowercase().to_ascii()
}
/// Presentation of one RR for the Control Plane: MX/SRV priority apart, TXT unquoted.
fn proto_record(r: &Record) -> ProtoRecord {
    let (content, priority) = match &r.data {
        RData::MX(mx) => (mx.exchange.to_ascii(), Some(u32::from(mx.preference))),
        RData::SRV(srv) => (
            format!("{} {} {}", srv.weight, srv.port, srv.target.to_ascii()),
            Some(u32::from(srv.priority)),
        ),
        RData::TXT(txt) => (
            txt.txt_data
                .iter()
                .map(|s| String::from_utf8_lossy(s))
                .collect::<String>(),
            None,
        ),
        RData::Update0(_) => (String::new(), None),
        other => (other.to_string(), None),
    };
    ProtoRecord {
        name: lower(&r.name),
        r#type: r.record_type().to_string(),
        content,
        ttl: r.ttl,
        priority,
        rdata: Vec::new(),
    }
}

fn empty(r: &Record) -> bool {
    matches!(r.data, RData::Update0(_))
}

/// RFC 2136 §2.4 (§3.2: TTL 0). Same name and type with values = one "exists (value dependent)".
pub fn prerequisites(records: &[Record]) -> Option<Vec<UpdatePrerequisite>> {
    let mut out: Vec<UpdatePrerequisite> = Vec::new();
    for r in records {
        if r.ttl != 0 {
            return None;
        }
        let (name, rtype) = (lower(&r.name), r.record_type());
        let kind = match (r.dns_class, rtype) {
            (DNSClass::ANY, RecordType::ANY) if empty(r) => PrereqKind::NameInUse,
            (DNSClass::NONE, RecordType::ANY) if empty(r) => PrereqKind::NameNotInUse,
            (DNSClass::ANY, _) if empty(r) => PrereqKind::RrsetExists,
            (DNSClass::NONE, _) if empty(r) => PrereqKind::RrsetAbsent,
            (DNSClass::IN, _) if !empty(r) => {
                let content = proto_record(r).content;
                if let Some(p) = out.iter_mut().find(|p| {
                    p.kind == PrereqKind::RrsetExistsValue as i32
                        && p.name == name
                        && p.r#type == rtype.to_string()
                }) {
                    p.contents.push(content);
                    continue;
                }
                out.push(UpdatePrerequisite {
                    kind: PrereqKind::RrsetExistsValue as i32,
                    name,
                    r#type: rtype.to_string(),
                    contents: vec![content],
                });
                continue;
            }
            _ => return None,
        };
        out.push(UpdatePrerequisite {
            kind: kind as i32,
            name,
            r#type: if rtype == RecordType::ANY {
                String::new()
            } else {
                rtype.to_string()
            },
            contents: Vec::new(),
        });
    }
    Some(out)
}

/// RFC 2136 §2.5.
pub fn op(r: &Record) -> Option<UpdateOp> {
    let kind = match (r.dns_class, r.record_type()) {
        (DNSClass::IN, RecordType::ANY) => return None,
        (DNSClass::IN, _) if !empty(r) => OpKind::Add,
        (DNSClass::ANY, RecordType::ANY) if empty(r) => OpKind::DeleteName,
        (DNSClass::ANY, _) if empty(r) => OpKind::DeleteRrset,
        (DNSClass::NONE, RecordType::ANY) => return None,
        (DNSClass::NONE, _) if !empty(r) => OpKind::DeleteRr,
        _ => return None,
    };
    Some(UpdateOp {
        kind: kind as i32,
        record: Some(proto_record(r)),
    })
}
