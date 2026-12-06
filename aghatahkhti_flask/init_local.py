from pathlib import Path
import secrets
root=Path(__file__).resolve().parent
env=root/'.env'
if not env.exists(): env.write_text((root/'.env.example').read_text(encoding='utf-8'),encoding='utf-8')
lines=env.read_text(encoding='utf-8').splitlines()
updated=[]
for line in lines:
    if line.startswith('APP_SECRET_KEY=') and ('replace-with-' in line or line.split('=',1)[1].strip()==''):
        line='APP_SECRET_KEY='+secrets.token_urlsafe(48)
    updated.append(line)
env.write_text('\n'.join(updated)+'\n',encoding='utf-8')
