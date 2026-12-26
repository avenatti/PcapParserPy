import argparse, csv, json, sys
from . import analyze, __version__

def main():
    parser=argparse.ArgumentParser(description='Offline PCAP traffic and scan evidence analysis')
    parser.add_argument('capture'); parser.add_argument('--threshold',type=int,default=10); parser.add_argument('--format',choices=['text','json','csv'],default='text'); parser.add_argument('--version',action='version',version=__version__)
    args=parser.parse_args()
    try: report=analyze(args.capture,args.threshold)
    except (OSError,ValueError) as exc: parser.exit(2,f'Error: {exc}\n')
    if args.format=='json': print(json.dumps(report,indent=2))
    elif args.format=='csv':
        fields=['type','source','destination','unique_ports','ports','threshold_met']; writer=csv.DictWriter(sys.stdout,fieldnames=fields); writer.writeheader()
        for row in report['observations']: writer.writerow({**row,'ports':';'.join(map(str,row['ports']))})
    else:
        print('Capture counts:',report['counts']); print('TCP outcomes:',report['tcp_outcomes'])
        for row in report['observations']:
            if row['threshold_met']: print(f"{row['type']:10} {row['source']} -> {row['destination']}: {row['unique_ports']} distinct ports")
if __name__=='__main__': main()
