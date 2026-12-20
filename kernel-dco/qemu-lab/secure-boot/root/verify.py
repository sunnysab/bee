import os,sys,subprocess

import time,json,hashlib
sp=subprocess
os.umask(0o077)
def allocations():
 if not os.path.exists('/proc/allocinfo'):print('NO_ALLOCINFO');return
 with open('/proc/allocinfo') as f:
  print('ALLOC',[l.strip() for l in f if 'bee_dco' in l or 'kernel-dco/src/' in l][:14])
def usage():
 u=os.statvfs('/')
 print('ROOT_USAGE',u.f_blocks*u.f_bsize//1024,u.f_bavail*u.f_bsize//1024,u.f_favail,open('/proc/meminfo').read().split('MemAvailable:')[1].splitlines()[0])
usage()
os.mkdir('/tmp',0o700)
os.mkdir('/run',0o700)
N=2
def run(*args):
 r=sp.run(args,capture_output=True,timeout=5)
 if r.returncode:print('ERROR',args[:3],r.returncode,r.stderr[:400],r.stdout[:180]);raise RuntimeError()
 return r.stdout
def bee(*args):return run('bee',*args)
def info(*args):return json.loads(bee(*args))
def mem(i):return '/m'+str(i)
def addr(i):return '10.95.0.'+str(i+1)
def bind(i):return '127.0.0.1:'+str(51110+i)
def state(i):return info('tools','control','--json',mem(i)+'/member.sock','{"op":"status"}')
root='/mesh/authority.identity'
def admin(*args):return info('admin','acl',*args,'--socket','/m0/a','--admin-key',root,'--json')
print('VERSION',bee('--version'))
bee('network','create','--name','lab','--cidr','10.95.0.0/24','/mesh')
authority=info('identity','show',root,'--json')['public']
ids=[]
for i in range(N):
 os.mkdir(mem(i),0o700)
 run('mount','-t','tmpfs','-o','size=60m,mode=0700','tmpfs',mem(i))
 ids.append(info('identity','create',mem(i)+'/identity','--json'))
 bee('network','member','add','--network','/mesh','--public',ids[i]['public'],'--address',addr(i),'--out','/issue'+str(i))
for i in range(N):
 pkg='/p'+str(i)
 bee('network','member','refresh','--network','/mesh','--public',ids[i]['public'],'--out',pkg)
 args=['member','join','--package',pkg,'--bind',bind(i)]
 for j in (range(1,N) if i==0 else [0]):args+=['--bootstrap',mem(j)+'/member.tckt',bind(j)]
 bee(*args,'--local-socket',mem(i))
 if i==0:
  cfg='/m0/member.toml'
  txt=open(cfg).read()
  txt='kernel_endpoint = "auto"\nadmin_socket = "/m0/a"\nadmin_local_operator = true\nadmin_public_key = "'+authority+'"\n'+txt.replace('[management]','[management]\nsigner_file = "'+root+'"')
  open(cfg,'w').write(txt)
nodes=[]
try:
 for i in range(N):
  nodes.append(sp.Popen(['bee','member','run','--mode','userspace',mem(i)],stdout=open('/log'+str(i),'wb'),stderr=sp.STDOUT))
 for n in range(65):
  time.sleep(.1)
  assert all(p.poll()==None for p in nodes)
  if all(os.path.exists(mem(i)+'/member.sock') and info('member','status','--socket',mem(i)+'/member.sock','--json')['node_ipv4']==addr(i) and state(i)['scheduler']['paths'] for i in range(N)):break
 else: raise RuntimeError('MEMBERS_NOT_READY')
 for i in range(N):
  v=info('doctor','--config',mem(i)+'/member.toml','--socket',mem(i)+'/member.sock','--only','dataplane','--json')
  print('CHECK',i,v)
  assert v['errors']==0 and v['warnings']==int(i==0)
  if not i:
   detail=v['checks'][0]['detail']
   assert all(x in detail for x in ('DCO_FAMILY_NOT_FOUND','kernel_endpoint','TUN','config.reload'))
  result=info('member','bench','--socket',mem(i)+'/member.sock','--json',ids[1-i]['node'])
  ch=result['channels'][0]
  print('PAYLOAD',i,ch['receive'],ch['lost_chunks'])
  assert ch['receive']['packets']==1024 and ch['lost_chunks']==0
 print('USERSPACE_SIGNING_OK')
finally:
 for i,p in enumerate(nodes):
  if p.poll()==None:p.terminate()
  else:print('ERROR',i,open('/log'+str(i),'rb').read()[-250:])
 for p in nodes:p.wait(2)
