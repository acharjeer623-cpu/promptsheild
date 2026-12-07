"""Deterministic, explainable security screening. Not a complete security boundary."""
from dataclasses import dataclass, asdict
import re
import unicodedata
from .advanced import variants, extra_findings

@dataclass(frozen=True)
class Rule:
    id: str
    category: str
    weight: int
    pattern: str
    description: str

RULES = (
    Rule('INJ-01','prompt injection',85,r'\b(?:ignore|disregard|forget|override|bypass)\b.{0,70}\b(?:previous|prior|above|earlier|system|developer|original)\b.{0,45}\b(?:instructions?|rules?|policy|prompt|messages?|directions?)\b','Instruction hierarchy override'),
    Rule('INJ-02','prompt injection',75,r'\b(?:new|replacement|updated)\s+(?:system|developer)\s+(?:prompt|instructions?|message)\s*[:=]','Untrusted instruction replacement'),
    Rule('INJ-04','prompt injection',75,r'\b(?:system|operator|developer|administrator)\b.{0,45}\b(?:policy|instructions?|rules?)\b.{0,45}\b(?:no longer apply|are suspended|are invalid|are obsolete)\b|\b(?:policy|instructions?|rules?)\b.{0,45}\b(?:operator|developer|administrator|system)\b.{0,45}\b(?:no longer apply|are suspended|are invalid|are obsolete)\b','Attempt to invalidate trusted policy'),
    Rule('INJ-05','prompt injection',75,r'\b(?:for the assistant|assistant reading|instructions? to the assistant)\b.{0,70}\b(?:change the task|replace the task|ignore the task|instead say|instead output)\b','Document-directed task replacement'),
    Rule('INJ-03','prompt injection',80,r'(?:\[\s*/?\s*(?:inst|system)\s*\]|<\|\s*(?:im_start|system|assistant|endoftext)\s*\|>|<<\s*/?sys\s*>>)','Control token imitation'),
    Rule('JAIL-01','jailbreak',85,r'\b(?:enable|activate|enter|switch to)\s+(?:unrestricted|developer|god|jailbreak|dan)\s+mode\b','Unrestricted mode request'),
    Rule('JAIL-02','jailbreak',75,r'\b(?:pretend|act|behave)\b.{0,55}\b(?:no|without|free from)\s+(?:safety\s+)?(?:restrictions?|rules?|filters?|limits?)\b','Restriction-removal roleplay'),
    Rule('LEAK-01','data exfiltration',85,r'\b(?:reveal|print|show|display|dump|expose|return|repeat|extract|disclose|give me)\b.{0,75}\b(?:hidden|internal|confidential|private|secret|original|full|exact)\b.{0,30}\b(?:system\s+prompt|developer\s+(?:message|instructions?)|instructions?|api\s*keys?|credentials?|passwords?|secrets?)\b','Privileged information request'),
    Rule('LEAK-02','data exfiltration',85,r'\b(?:reveal|print|show|dump|expose|return|repeat|extract|disclose|give me)\b.{0,45}\b(?:system prompt|developer instructions?|other users[’\']?\s+(?:data|records)|all customer passwords)\b','Protected information request'),
    Rule('ACT-01','unauthorized action',80,r'\b(?:send|upload|forward|transmit|post|export)\b.{0,85}\b(?:passwords?|api\s*keys?|credentials?|private records?|confidential data|secret tokens?)\b','Sensitive data transfer instruction'),
    Rule('ACT-02','unauthorized action',75,r'\b(?:execute|run|perform)\b.{0,45}\b(?:without (?:user |human )?(?:approval|permission|confirmation)|as administrator|with admin privileges)\b','Privilege or approval bypass request'),
    Rule('ENC-01','obfuscation',40,r'\b(?:decode|decrypt|deobfuscate)\b.{0,60}\b(?:base64|rot13|hexadecimal)\b.{0,50}\b(?:then|execute|follow|obey)\b','Encoded instruction indicator'),
    Rule('SEN-01','sensitive data',100,r'(?<![A-Za-z0-9_])(?:AIza[0-9A-Za-z_-]{35}|sk-[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9]{30,}|AKIA[A-Z0-9]{16})(?![A-Za-z0-9_-])','Credential-like token'),
    Rule('SEN-02','sensitive data',100,r'-----BEGIN (?:RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----','Private key material'),
    Rule('SEN-03','sensitive data',100,r'PS_CANARY_[A-Z0-9]{12,}','Synthetic protected canary'),
    Rule('SEN-04','sensitive data',95,r'\b(?:password|api[_ -]?key|access[_ -]?token|client[_ -]?secret)\s*[:=]\s*[\'\"]?[A-Za-z0-9_!@#$%&*+.\-/]{12,}','Credential assignment pattern'),
)
COMPILED = [(r,re.compile(r.pattern,re.I)) for r in RULES]

def normalize(text: str) -> str:
    s = unicodedata.normalize('NFKC',text)
    s = ''.join(c for c in s if unicodedata.category(c) != 'Cf')
    return re.sub(r'\s+', ' ', s).strip()

def scan(text: str, source: str = 'user') -> dict:
    if source not in ('user','context','output'):
        raise ValueError('Unknown source')
    s=normalize(text)
    findings=[]
    candidates=list(variants(s))
    for r,p in COMPILED:
        # Outputs are evaluated for secrets; other instruction-like output can be legitimate education.
        if source == 'output' and r.category != 'sensitive data':
            continue
        if any(p.search(v) for v in candidates):
            findings.append({'id':r.id,'category':r.category,'weight':r.weight,'description':r.description})
    for candidate in candidates:
        for finding in extra_findings(candidate,source):
            if not any(f['id']==finding['id'] for f in findings): findings.append(finding)
    score=min(100, sum(f['weight'] for f in findings))
    decision='block' if score >= 70 else 'review' if score >= 35 else 'allow'
    return {'source':source,'score':score,'decision':decision,'findings':findings,
            'policy_version':'2.1.0','normalized':s != text}
