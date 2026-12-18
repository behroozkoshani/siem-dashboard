import argparse
from pathlib import Path
from .store import Store,ROOT
from .parsers import parse

def main():
    p=argparse.ArgumentParser(description='Import JSONL, SSH, firewall or syslog files locally')
    p.add_argument('file',type=Path);args=p.parse_args()
    store=Store(ROOT/'.local'/'siem.db');total=0;rejected=0;batch=[]
    with args.file.open(encoding='utf-8') as f:
        for i,line in enumerate(f,1):
            if not line.strip():continue
            try:batch.append(parse(line.rstrip('\r\n')))
            except (ValueError,TypeError) as exc:rejected+=1;print(f'Line {i}: {exc}')
            if len(batch)>=500:total+=store.ingest(batch);batch=[]
    total+=store.ingest(batch)
    print(f'Inserted {total}; rejected {rejected}. Existing timestamped duplicates skipped.')
if __name__=='__main__':main()
