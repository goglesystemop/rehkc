"""Fixed benign native child. Reads approved input as DATA, never executes it."""
import hashlib,json,sys
def main():
    if len(sys.argv)!=2:raise ValueError('Exactly one approved input required')
    digest=hashlib.sha256();size=0
    with open(sys.argv[1],'rb') as source:
        while block:=source.read(1024*1024):
            size+=len(block)
            if size>64*1024**2:raise ValueError('Windows hash diagnostic input limit 64 MiB')
            digest.update(block)
    print(json.dumps(dict(sha256=digest.hexdigest(),bytes=size)))
if __name__=='__main__':main()
