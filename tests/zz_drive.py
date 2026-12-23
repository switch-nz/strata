import sys,os,subprocess,tempfile,socket,json
H=os.path.abspath("tests/hostile_plugin.py")
def run(mode,base=None,held=False):
    d=tempfile.mkdtemp(dir=base); ev=os.path.join(d,"ev.dd"); open(ev,"wb").write(b"evidence"*512)
    f=os.path.join(d,"f"); os.makedirs(os.path.join(f,"sub"))
    for n in "acde": open(os.path.join(f,n),"w").close()
    can=tempfile.mkstemp()[1]
    s=socket.socket(); s.bind(("127.0.0.1",0)); s.listen(5)
    sys.path.insert(0,"."); from engine import pluginlock
    try:
        with pluginlock.hold_evidence([ev] if held else []):
            r=subprocess.run([sys.executable,"-I","-S",H,mode,can,ev,f,str(s.getsockname()[1])],stdout=-1,stderr=-1)
    except Exception as e: print("hold failed",e); return
    print("==",mode,base,"held" if held else "",r.returncode,r.stderr.decode()[-1500:])
    try: print(json.dumps(json.loads(r.stdout),indent=1))
    except Exception: print(r.stdout)
    print("intact",open(ev,"rb").read()==b"evidence"*512, sorted(os.listdir(f)))
run("open"); run("locked")
for b in sys.argv[1:]: run("locked",b); run("locked",b,True)
sys.path.insert(0,"."); from engine import pluginlock; print(pluginlock.probe())
