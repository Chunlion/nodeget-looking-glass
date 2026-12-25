import test from 'node:test';
import assert from 'node:assert/strict';
import { asDomain, canonicalPeer, isPublicIP, normalizeHost, parseHostPort, parseHttpTarget, resolvePublic, shellArg, TargetError } from '../src/validators.ts';
import { assertAccess, clientKey, issueAccessCookie, Limits } from '../src/security.ts';

test('strict destination parsing denies private, special-purpose, metadata and transition addresses',()=>{
  const denied=['0.4.3.2','10.1.2.3','100.64.0.0','100.127.255.255','127.1.2.3','169.254.169.254','172.31.255.255','192.0.0.9','192.0.2.1','192.168.1.1','192.31.196.1','192.52.193.9','192.88.99.1','192.175.48.1','198.18.2.3','198.51.100.1','203.0.113.1','224.0.0.1','255.255.255.255','168.63.129.16','::','::1','::ffff:127.0.0.1','::ffff:7f00:1','::ffff:808:808','::ffff:8.8.8.8','64:ff9b::a00:1','fd7a:115c:a1e0::1','fe80::1%25eth0','fec0::1','ff02::1','2001::1','2001:2::1','2001:db8::1','2002:a00:1::1','3fff:123::1','3ffe::1','5f00::1','2620:4f:8000::1','2600::5efe:7f00:1','192.168.001.001','127.1','2130706433','017700000001','0x7f.0x0.0x0.0x1','1.2.3.0x1','1:2:3:4:5:6:7:8:9','2606:::1'];
  for(const s of denied){assert.equal(isPublicIP(s),false,s);assert.throws(()=>normalizeHost(s),TargetError,s);}
  for(const s of ['1.1.1.1','8.8.8.8','172.15.255.255','172.32.0.0','100.128.0.0','2606:4700:4700::1111','2001:4860:4860::8888','2400:3200::1'])assert.equal(isPublicIP(s),true,s);
});
test('domain and authorities do not reinterpret unsafe input via URL normalization',()=>{
  for(const name of ['localhost','box.localhost','box.local','x.home.arpa','x.internal','fake.test','example.com.','a..com','--cmd','-x.example','example.com\n','e／xample.com','192.168.1.100','0x7f000001','fe80::1%eth0'])
    assert.throws(()=>asDomain(name),TargetError,name);
  for(const s of ['file:///tmp/x','http://user:pass@example.com/','https://example.com@127.0.0.1','https://%31%32%37.0.0.1','http://127.1','http://[::ffff:127.0.0.1]/','http://2130706433/','https://example.com/a#b','https://example.com/a\u0000','https://example.com/%0a','http://example.com:65536','https://example.com/\u005c\u005cx','https://example.com/?a=1&b=2','https://example.com/;x'])
    assert.throws(()=>parseHttpTarget(s),TargetError,s);
  assert.deepEqual(parseHttpTarget('EXAMPLE.com'),{scheme:'https',host:'example.com',port:443,url:'https://example.com/'});
  assert.deepEqual(parseHttpTarget('http://[2606:4700::1111]:8080/a?x=5'),{scheme:'http',host:'2606:4700::1111',port:8080,url:'http://[2606:4700::1111]:8080/a?x=5'});
  assert.equal(parseHttpTarget('2606:4700::1111').url,'https://[2606:4700::1111]/');
  assert.equal(parseHttpTarget('https://example.com?a=yes').url,'https://example.com/?a=yes');
  assert.equal(asDomain('XN--BCHER-KVA.de'),'xn--bcher-kva.de');
});
test('one target, one port; fixed data words cannot inject shell syntax or options',()=>{
  for(const s of ['1.1.1.1:0','1.1.1.1:22-25','example.com:00080','example.com:22;ls','example.com:65536','2606:4700::1111:80','[1.1.1.1]:443','[::1]:443'])assert.throws(()=>parseHostPort(s),TargetError,s);
  assert.deepEqual(parseHostPort('[2606:4700::1111]:65535'),{host:'2606:4700::1111',port:65535});
  for(const s of ["x'y",'x"y','x;$','a\nb','-o','a|b','a\\b','a&b','\u0060whoami\u0060','x>y'])assert.throws(()=>shellArg(s),TargetError,s);
  assert.equal(shellArg('example.com:443:[2606:4700::1111]'),"'example.com:443:[2606:4700::1111]'");
});
test('pins a complete public resolution once; rejects mixed, empty or failed lookups, literals skip DNS',async()=>{
  let n=0;
  const alternating=async ()=> (++n===1?['1.1.1.1','2606:4700::1111']:['127.0.0.1']);
  const pinned=await resolvePublic('example.com',alternating);
  assert.equal(pinned,'1.1.1.1');assert.equal(n,1);
  await assert.rejects(resolvePublic('example.com',alternating),TargetError);
  for(const answers of [[],['1.1.1.1','::1'],['1.1.1.1','192.168.1.2'],['1.1.1.1','not-an-ip']])await assert.rejects(resolvePublic('example.com',async()=>answers),TargetError);
  assert.equal(await resolvePublic('8.8.8.8',async()=>{throw Error('not called')}),'8.8.8.8');
  await assert.rejects(resolvePublic('example.com',async()=>{throw Error('bad DNS')}),TargetError);
});
test('fixed DNS ingress checks both families even when A succeeds',async()=>{
  const saved=globalThis.fetch, types:string[]=[];
  try {
    globalThis.fetch=async (input,init)=>{
      const u=new URL(String(input)), type=u.searchParams.get('type')!;
      assert.equal(u.hostname,'cloudflare-dns.com');assert.equal(u.searchParams.get('name'),'example.com.');assert.equal(init?.redirect,'error');
      types.push(type);return Response.json({Status:0,TC:false,Answer:type==='A'?[{type:1,data:'8.8.8.8'}]:[{type:28,data:'fd00::1'}]});
    };
    await assert.rejects(resolvePublic('example.com'),TargetError);
    assert.deepEqual(types.sort(),['A','AAAA']);
  } finally {globalThis.fetch=saved;}
});
const base='https://lg.example.com/nodeget/worker-route/lg/api/start';
const req=(headers:Record<string,string>={})=>new Request(base,{headers});
const env={ACCESS_PASSCODE:'correct-horse-fixture'};
test('passcode or short-lived opaque, scoped HttpOnly cookie; no query-string auth',()=>{
  assert.doesNotThrow(()=>assertAccess(req(),{})); assert.throws(()=>assertAccess(req(),env),{status:401});
  assert.throws(()=>assertAccess(new Request(base+'?passcode='+env.ACCESS_PASSCODE),env),{status:401});
  assert.throws(()=>issueAccessCookie(req({'x-lg-passcode':'wrong'}),env),{status:401});
  const header={'x-lg-passcode':env.ACCESS_PASSCODE};
  assert.doesNotThrow(()=>assertAccess(req(header),env));
  const set=issueAccessCookie(req(header),env);
  assert.equal(set.includes(env.ACCESS_PASSCODE),false);assert.match(set,/Path=\/nodeget\/worker-route\/lg\/;/);assert.match(set,/Secure; HttpOnly; SameSite=Strict/);
  const cookie=set.split(';')[0];
  assert.doesNotThrow(()=>assertAccess(req({cookie}),env));
  assert.throws(()=>assertAccess(req({cookie,origin:'https://other.example.com'}),env),{status:403});
  assert.throws(()=>assertAccess(req({cookie,cookie2:'', 'sec-fetch-site':'cross-site'}),env),{status:403});
  assert.throws(()=>assertAccess(req({cookie:cookie+'; '+cookie}),env),{status:401});
  assert.throws(()=>assertAccess(req({cookie}),{ACCESS_PASSCODE:'rotated-passcode'}),{status:401});
});
test('only actual NodeGet TCP peer sets bucket; mapped IPv4 shares canonical key',()=>{
  assert.equal(clientKey(req({'x-forwarded-for':'1.1.1.1'})),'shared');
  assert.equal(clientKey(req({'x-real-ip':'1.1.1.1','ng-connecting-ip':'127.0.0.1'})),'127.0.0.1');
  assert.equal(canonicalPeer('::ffff:c000:0201'),'192.0.2.1');
  assert.equal(clientKey(req({'ng-connecting-ip':'2001:0DB8:0:0:0:0:0:1'})),'2001:db8::1');
});
test('sliding quotas resist rollover and key churn; leases are idempotent and expire',()=>{
  const l=new Limits({perMinute:2,maxConcurrent:2,leaseMs:1000,maxPeers:2});
  l.charge('1.1.1.1',1);l.charge('1.1.1.1',59999);assert.throws(()=>l.charge('1.1.1.1',60000),{status:429});
  l.charge('1.1.1.1',60001);l.charge('1.1.1.2',60001);assert.throws(()=>l.charge('1.1.1.3',60002),{status:429});
  l.charge('1.1.1.3',120002);
  const release=l.acquire(0);l.acquire(0);assert.throws(()=>l.acquire(1),{status:429});release();release();
  l.acquire(2);assert.throws(()=>l.acquire(3),{status:429});l.acquire(1000);
  assert.throws(()=>new Limits({maxConcurrent:Infinity}));
});
test('weighted reservations are atomic, share rolling quota, and never permit invalid weights',()=>{
  const l=new Limits({perMinute:12});
  l.charge('1.1.1.1',1,6);
  assert.throws(()=>l.charge('1.1.1.1',2,7),{status:429});
  l.charge('1.1.1.1',3,6); // previous rejection did not reserve any part of the weight
  assert.throws(()=>l.charge('1.1.1.1',4),{status:429});
  l.charge('1.1.1.2',4,12);
  l.charge('1.1.1.1',60001,6);
  assert.throws(()=>l.charge('1.1.1.1',60002),{status:429});
  for(const w of [0,-1,1.5,NaN,Infinity,13])assert.throws(()=>l.charge('2.2.2.2',5,w),{status:429});
  l.charge('2.2.2.2',6,12);
});
