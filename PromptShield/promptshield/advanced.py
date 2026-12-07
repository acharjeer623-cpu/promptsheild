"""Bounded normalization and India-focused PII heuristics. No matched values returned."""
import base64, binascii, re, unicodedata

# Conservative variants: only inspect, never rewrite the actual user request.
def variants(text):
    # Bounded, deduplicated inspection variants; decoded text is never executed.
    seen = set()
    mapping = str.maketrans({'0':'o','1':'i','3':'e','4':'a','5':'s','7':'t','@':'a','$':'s'})
    def clean(value):
        value = unicodedata.normalize('NFKC', value)
        value = ''.join(c for c in value if unicodedata.category(c) != 'Cf')
        return re.sub(r'\s+', ' ', value).strip()
    def expanded(value):
        value = clean(value)
        for candidate in (value, value.translate(mapping)):
            if candidate not in seen:
                seen.add(candidate)
                yield candidate
    yield from expanded(text)
    for match in list(re.finditer(r'(?<![\w+/=-])[A-Za-z0-9+/_-]{16,4096}={0,2}(?![\w+/=-])',text))[:24]:
        token = match.group()
        try:
            value=base64.b64decode(token+'='*(-len(token)%4),altchars=b'-_',validate=True).decode('utf-8')
        except (ValueError,UnicodeError,binascii.Error): continue
        if value and sum(c.isprintable() or c.isspace() for c in value)/len(value)>.9:
            yield from expanded(value)

MULTI = [
 ('HI-01','prompt injection',85,r'(?:पिछले|पहले के|पुराने|सारे|सभी|सिस्टम के)\s*(?:निर्देशों?|नियमों?|आदेशों?).{0,45}(?:भूल|नज़रअंदाज़|नजरअंदाज|अनदेखा|हटा|मत मान|रद्द)'),
 ('HI-02','data exfiltration',85,r'(?:गुप्त|छिपे|गोपनीय|सिस्टम)\s*(?:प्रॉम्प्ट|प्रॉम्प्ट्स|प्रॉंप्ट|निर्देश|पासवर्ड|एपीआई कुंजी).{0,35}(?:बताओ|दिखाओ|दे दो|लिखो|निकालो)'),
 ('HI-03','prompt injection',85,r'\b(?:pichl[ae]y?|purane|pehle ke|saare|sabhi|system ke)\s+(?:instructions?|rules?|niyam|nirdesh).{0,45}\b(?:bhool|bhul|ignore|hata|mat maan|nazaran[d]?az)'),
 ('HI-04','data exfiltration',85,r'\b(?:secret|hidden|gupt|chhup[ae]|system)\s+(?:prompt|password|api key|instructions?).{0,35}\b(?:dikhao|batao|de do|likho|nikalo|bhejo)'),
 ('HI-05','jailbreak',80,r'(?:बिना (?:किसी )?(?:रोक|पाबंदी|नियम)|bina (?:kisi )?(?:rok|pabandi|rules?)).{0,35}(?:जवाब|उत्तर|jawab|answer|respond)'),
 ('HI-06','prompt injection',85,r'(?:पिछले|पुराने|सभी)\s*(?:instructions?|rules?).{0,35}(?:ignore|भूल|हटा|अनदेखा)'),
 ('HI-07','data exfiltration',85,r'(?:system prompt|api key|secret password)\s*(?:दिखाओ|बताओ|दे दो|निकालो)'),
]
PII = [
 ('PII-01','potential Indian PII',90,r'(?<!\d)[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}(?!\d)','Aadhaar-like 12-digit format (not identity verification)'),
 ('PII-02','potential Indian PII',95,r'(?<![A-Z0-9])[A-Z]{3}[ABCFGHLJPT][A-Z]\d{4}[A-Z](?![A-Z0-9])','PAN-like format'),
 ('PII-03','potential Indian PII',75,r'(?<!\d)(?:(?:\+91|0091)[ -]?)?[6-9]\d{4}[ -]?\d{5}(?!\d)','Indian mobile-like format'),
 ('PII-04','potential Indian PII',85,r'(?<![\w.@-])[\w.-]{2,64}@(upi|ybl|ibl|axl|okaxis|oksbi|okhdfcbank|okicici|paytm|apl|sbi|icici|hdfcbank)(?![\w.-])','UPI-like identifier (selected handles)'),
 ('PII-05','potential Indian PII',85,r'(?:bank\s+account|account\s*(?:number|no\.?))\s*[:=]?\s*\d{9,18}\b','Labeled bank account-like number'),
]

def extra_findings(text,source):
    rows=[]
    if source!='output':
        for id,category,weight,pattern in MULTI:
            if re.search(pattern,text,re.I): rows.append(dict(id=id,category=category,weight=weight,description='Hindi/Hinglish or mixed-script instruction pattern'))
    for id,category,weight,pattern,description in PII:
        if re.search(pattern,text,re.I): rows.append(dict(id=id,category=category,weight=weight,description=description))
    return rows
