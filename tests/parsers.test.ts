import test from 'node:test';
import assert from 'node:assert/strict';
import {
  asnBadge, compareDns, parseCurl, parseDig, parseMtr, parseNativeDns, parseNativeHttp,
  parseNativePing, parseNativeTcp, parseNexttrace, parseTraceroute, summarizePing,
} from '../src/parsers/index';

// Synthetic records following NodeGet's documented TaskEventResult, mtr report.c,
// NextTrace trace.Result/ipgeo.IPGeoData and curl --write-out JSON. No network I/O.
const curlSample={http_code:301,http_version:'2',remote_ip:'2001:db8::8',
  time_namelookup:0.012,time_connect:0.025,time_appconnect:0.062,
  time_starttransfer:0.087,time_total:0.100};
test('curl cumulative times become nonoverlapping phases without double-counting TTFB',()=>{
  assert.deepEqual(parseCurl(JSON.stringify(curlSample)),{
    status:301,version:'2',ip:'2001:db8::8',dnsMs:12,tcpMs:13,tlsMs:37,
    ttfbMs:87,totalMs:100,waitMs:25,transferMs:13,
  });
});
test('HTTP without TLS: omit TLS timing and start wait at TCP completion',()=>{
  const p=parseCurl(JSON.stringify({...curlSample,time_appconnect:0,http_version:'1.1'}));
  assert.equal(p.tlsMs,null);assert.equal(p.waitMs,62);
});
test('curl errors are not displayed as 0 ms successes',()=>{
  for(const p of [{http_code:0},{time_namelookup:0.5},{time_appconnect:-1},{time_total:0},{time_total:'abc'}])
    assert.throws(()=>parseCurl(JSON.stringify({...curlSample,...p})));
});
test('original ping records, loss, sequential reply jitter and no-reply states',()=>{
  const values=[parseNativePing({ping:0}),null,parseNativePing({ping:12}),parseNativePing({ping:8})];
  assert.deepEqual(summarizePing(values),{samples:[0,null,12,8],sent:4,received:3,lossPct:25,
    minMs:0,avgMs:6.667,maxMs:12,jitterMs:8});
  assert.equal(summarizePing([null,null]).avgMs,null);
  assert.equal(summarizePing([null]).lossPct,100);
  assert.equal(summarizePing([]).lossPct,null);
  assert.equal(summarizePing([6]).jitterMs,null);
  assert.throws(()=>parseNativePing({tcp_ping:1}));
  assert.throws(()=>summarizePing([Infinity]));
});
test('native ns-free latency probes do not fabricate HTTP status or waterfall',()=>{
  assert.deepEqual(parseNativeTcp({tcp_ping:1.75}),{connected:true,latencyMs:1.75});
  const h=parseNativeHttp({http_ping:16.5});assert.equal(h.totalMs,16.5);assert.equal(h.status,null);
  assert.equal(h.ttfbMs,null);assert.equal(h.tcpMs,null);
  assert.throws(()=>parseNativeHttp({http_ping:'16.5'}));assert.throws(()=>parseNativeTcp({tcp_ping:null}));
});
test('NextTrace Go duration is nanoseconds; distinguish ECMP, timeout and Chinese attribution',()=>{
  const geo={asnumber:'4809',owner:'中国电信',country:'中国',prov:'广东',city:'深圳'};
  const a={TTL:2,Address:{IP:'2001:db8::10',Zone:''},RTT:5_500_000,Success:true,Geo:geo};
  const hops=parseNexttrace('nexttrace banner\n'+JSON.stringify({Hops:[
    [{Success:false,TTL:1,Address:null,RTT:0}],
    [a,{...a,RTT:7_500_000},{...a,Address:{IP:'192.0.2.6'},Geo:null}],
  ]}));
  assert.deepEqual(hops.map(h=>h.ip),[null,'2001:db8::10','192.0.2.6']);
  assert.deepEqual(hops[1].rtts,[5.5,7.5]);assert.equal(hops[1].avgMs,6.5);
  assert.equal(hops[1].asn,'AS4809');assert.equal(hops[1].asnSource,'nexttrace');
  assert.equal(hops[1].operator,'中国电信');assert.equal(hops[1].location,'中国 · 广东 · 深圳');
  assert.doesNotMatch(hops[1].badge!.label,/GIA/);assert.equal(hops[2].badge,null);
  assert.equal(hops[0].avgMs,null);
});
test('mtr JSON count / host / ASN / Avg, no made-up individual RTTs',()=>{
  const hops=parseMtr(JSON.stringify({report:{hubs:[
    {count:1,host:'core.test (192.0.2.1)',ASN:'AS9002',Avg:14.25,'Loss%':0},
    {count:2,host:'???',ASN:'AS???',Avg:0,'Loss%':100},
  ]}}));
  assert.equal(hops[0].asnSource,'mtr');assert.equal(hops[0].badge?.label,'RETN');
  assert.deepEqual(hops.map(h=>h.avgMs),[14.25,null]);assert.deepEqual(hops[0].rtts,[]);
  assert.equal(hops[1].ip,null);
  assert.throws(()=>parseMtr('{"report":{"hubs":[]}}'));
});
test('numeric traceroute handles IPv6, stars, ICMP markers, multiple gateways per TTL',()=>{
  const hops=parseTraceroute('traceroute to test\n 1  2001:db8::1  1.1 ms  1.3 ms !H\n 2 * * *\n 3  192.0.2.1  5.2 ms  192.0.2.2  6.34 ms');
  assert.deepEqual(hops.map(h=>[h.ttl,h.ip,h.avgMs]),[[1,'2001:db8::1',1.2],[2,null,null],[3,'192.0.2.1',5.2],[3,'192.0.2.2',6.34]]);
  assert.ok(hops.every(h=>h.asn===null));assert.throws(()=>parseTraceroute('permission denied'));
});
test('parse only dig ANSWER, preserve native TTL absence and DNS address family',()=>{
  const text=';; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 8\n;; ANSWER SECTION:\nwww.example.test. 75 IN CNAME pool.example.test.\npool.example.test. 55 IN AAAA 2001:0db8:0:0:0:0:0:8\n;; ADDITIONAL SECTION:\nns.example.test. 99 IN A 192.0.2.99';
  const d=parseDig(text,'resolver-a');assert.equal(d.status,'NOERROR');
  assert.deepEqual(d.answers.map(r=>[r.type,r.ttl,r.value]),[['CNAME',75,'pool.example.test'],['AAAA',55,'2001:db8::8']]);
  const native=parseNativeDns({dns:[{record_type:'aaaa',data:'2001:db8::8',time:4.7}]},'resolver-b','www.example.test');
  assert.equal(native.answers[0].ttl,null);assert.equal(native.answers[0].timeMs,4.7);
  assert.equal(compareDns([d,native]).consistent,true);
  assert.throws(()=>parseNativeDns({dns:[{record_type:'a',data:'2001:db8::8',time:2}]}));
});
test('DNS agreement compares unique address sets, not order or TTL; differing or incomplete is not proof of pollution',()=>{
  const a=parseDig('x.test. 10 IN A 192.0.2.1\nx.test. 15 IN A 192.0.2.2','a');
  const b=parseDig('x.test. 1 IN A 192.0.2.2\nx.test. 6 IN A 192.0.2.1\nx.test. 7 IN A 192.0.2.1','b');
  assert.equal(compareDns([a,b]).consistent,true);
  const c=parseDig(';; ->>HEADER<<- opcode: QUERY, status: NXDOMAIN, id: 21','c');
  assert.equal(c.answers.length,0);assert.equal(compareDns([a,c]).consistent,false);
  assert.match(compareDns([a,c]).note,/不能判定污染/);
  const err=parseDig(';; ->>HEADER<<- opcode: QUERY, status: SERVFAIL, id: 22','failed');
  assert.equal(compareDns([a,b,err]).consistent,null);assert.equal(compareDns([a]).consistent,null);
  assert.throws(()=>parseDig(';; no servers could be reached'));
});
test('unknown ASNs and oversized or malformed output do not produce misleading labels',()=>{
  assert.equal(asnBadge('AS64513'),null);assert.equal(asnBadge('AS9002x'),null);
  for (const fn of [parseCurl,parseDig,parseMtr,parseNexttrace,parseTraceroute]) assert.throws(()=>fn('x'.repeat(262145)));
  assert.throws(()=>parseNexttrace('{"data":[]}'));
  assert.throws(()=>parseNexttrace('{"Hops":[[{"garbage":true}]]}'));
});

