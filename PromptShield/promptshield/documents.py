"""Extract bounded text from local uploads only; no network or document execution."""
import base64, binascii, subprocess, sys, io
from html.parser import HTMLParser

class ExtractError(ValueError): pass
class TextHTML(HTMLParser):
    def __init__(self): super().__init__(convert_charrefs=True); self.parts=[]; self.visible=[]
    def handle_data(self,data): self.parts.append(data); self.visible.append(data)
    def handle_comment(self,data): self.parts.append(data)
    def handle_starttag(self,tag,attrs): self.parts.extend(v for k,v in attrs if v and (k in ('alt','title','aria-label','content','hidden','value','placeholder') or k.startswith(('data-','on'))))

def extract(kind,encoded):
    try: raw=base64.b64decode(encoded,validate=True)
    except (ValueError,binascii.Error): raise ExtractError('Invalid file encoding') from None
    if not raw or len(raw)>192*1024: raise ExtractError('Upload must be 1–196608 bytes')
    try:
        if kind=='pdf':
            if not raw.startswith(b'%PDF-'): raise ExtractError('Invalid PDF header')
            proc=subprocess.run([sys.executable,'-m','promptshield.documents','worker'],input=raw,capture_output=True,timeout=8)
            if proc.returncode: raise ExtractError('PDF unreadable, encrypted, too complex, or above extraction limits')
            text=proc.stdout.decode('utf-8')
        else:
            text=raw.decode('utf-8-sig')
            if kind=='html':
                parser=TextHTML(); parser.feed(text); parser.close(); text='\n'.join(parser.parts)
                # Also inspect text split across adjacent inline nodes. Keep both views.
                joined=''.join(parser.visible)
                if joined and joined not in text: text += '\n'+joined
    except (UnicodeError,subprocess.TimeoutExpired,OSError): raise ExtractError('File unreadable or extraction timed out') from None
    if not text.strip() or len(text)>12000: raise ExtractError('Extracted text must be 1–12000 characters; scanned PDFs need OCR first')
    return text

if __name__=='__main__':
    try:
        import resource
        # Process isolation with CPU and, on Linux, address-space bounds.
        resource.setrlimit(resource.RLIMIT_CPU,(5,5))
        if sys.platform.startswith('linux'): resource.setrlimit(resource.RLIMIT_AS,(512*1024**2,512*1024**2))
        from pypdf import PdfReader
        r=PdfReader(io.BytesIO(sys.stdin.buffer.read(192*1024+1)),strict=False)
        if r.is_encrypted or len(r.pages)>15: sys.exit(2)
        parts=[]; count=0
        for p in r.pages:
            value=p.extract_text() or ''; count+=len(value)+1
            if count>12000: sys.exit(2)
            parts.append(value)
        sys.stdout.buffer.write('\n'.join(parts).encode('utf-8'))
    except Exception: sys.exit(2)
