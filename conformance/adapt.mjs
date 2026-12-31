// Transform only the verified staging tree. Keep upstream case expressions and assertions.
import { readFileSync, writeFileSync } from 'node:fs';
const gate = '.h/b/conformance/gate/tests/gate.rs';
const http = '.h/b/conformance/subject/bdp-protocol/src/http.rs';
const source = readFileSync(gate, 'utf8');
const sender = readFileSync(http, 'utf8');
const calls = [
  ...source
    .slice(
      source.indexOf('async fn run_cases('),
      source.indexOf('(covered, failures, ran_ok)\n}', source.indexOf('async fn collect_cases(')),
    )
    .matchAll(
      /\brecord\(\s*"([^"]+)",\s*&mut covered,\s*&mut failures,\s*&mut ran_ok,\s*([^;]*?)\s*\)\s*\.await;/g,
    ),
];
if (calls.length !== source.match(/^    record\(/gm).length) throw Error('unparsed registration');
const cases = calls.map(([statement, label, expression]) => {
  const variant = expression.includes('&restricted_addr') ? 'restricted' : 'ordinary';
  const fixture =
    variant === 'restricted'
      ? 'restricted'
      : /page envelope|changes \+ negotiation/.test(label)
        ? 'bounded'
        : 'ordinary';
  const client = expression.includes('&remote') ? 'typed' : 'raw';
  const line = source.slice(0, source.indexOf(statement)).split('\n').length;
  return { label, variant, fixture, client, line, expression: expression.replace(/,$/, '') };
});
if (new Set(cases.map((c) => c.label)).size !== cases.length) throw Error('duplicate case');
writeFileSync('.h/cases.json', JSON.stringify(cases));
const focus = process.env.GATE_CASE;
const selected = cases.filter((item) => !focus || item.label === focus);
if (focus && selected.length !== 1) throw Error('unknown gate case');
// Collect raw failures even if the provider fails the typed discovery prerequisite.
const tests = cases
  .map(
    ({ label, client, expression }) => `
    if focus.as_deref().map_or(true, |s| s == ${JSON.stringify(label)}) {
    println!("BEGIN\\t{}", ${JSON.stringify(label)});
    let result = async {
        ${client === 'typed' ? 'let remote = RemoteScope::connect(addr.clone()).await.map_err(|_| String::from("discovery"))?;' : ''}
        ${expression}.await
    }.await;
    match result {
        Ok(rows) => println!("END\\tpass\\t{}", rows.iter().map(ToString::to_string).collect::<Vec<_>>().join(",")),
        Err(reason) => println!("END\\tfail\\t{}", if reason == "discovery" { "discovery" } else { "assertion or transport" }),
    }
    }`,
  )
  .join('\n');
const inner = `async fn tier1_gate_inner() {
    let addr = std::env::var("ordinary").unwrap().trim_end_matches('/').to_string();
    let restricted_addr = std::env::var("restricted").unwrap().trim_end_matches('/').to_string();
    let focus = std::env::var("GATE_CASE").ok().filter(|s| !s.is_empty());
    for route in bdp_gate::declared_routes() { println!("ROUTE\\t{}\\t{}\\t{}", route.op, route.method, route.path); }
    for (number, rule) in bdp_gate::store_wide_guarantees() { println!("RULE\\t{number}\\t{rule}"); }
    assert_eq!(denominator(), bdp_gate::source_surface());
    for member in bdp_gate::reflect_stdlib::callable_denominator(Some("reflect")) {
        println!("LEGACY\\t{member:?}");
    }
    for problem in bdp_gate::problem_codes() { println!("CODE\\t{problem}"); }
    for row in denominator() { println!("ROW\\t{row}"); }
    for requirement in bdp_gate::normative_surface() { println!("CORE\\t{requirement}"); }
    for (text, kind, evidence) in bdp_gate::obligation_ledger().registered {
        println!("LEDGER\\t{kind:?}\\t{evidence}\\t{text}");
    }
    ${tests}
}
`;
const start = source.indexOf('async fn tier1_gate_inner()');
const end = source.indexOf('\n}', start);
if (start < 0 || end < 0) throw Error('missing startup');
writeFileSync(gate, source.slice(0, start) + inner + source.slice(end + 2));
const adapted = sender
  .replace(
    '    let mut stream = TcpStream::connect(req.host).await?;',
    `    let (host, prefix) = req.host.trim_start_matches("http://").split_once('/').unwrap_or((req.host, ""));
    let allowed = ["ordinary", "restricted"].map(|key| std::env::var(key).unwrap());
    let mut stream = TcpStream::connect(host).await?;
    assert!(stream.peer_addr()?.ip().is_loopback());
    let mut req = req;
    let target;
    if !prefix.is_empty() {
        target = format!("/{}{}", prefix.trim_end_matches('/'), req.target);
        req.target = &target;
        req.host = host;
    }
    assert!(allowed.iter().any(|url| format!("http://{host}{}", req.target).starts_with(url)));
    req.headers.push(("authorization".into(), format!("Bearer {}", std::env::var("BPIM_SECRET").unwrap())));`,
  )
  .replace(
    /    let header_block: String = \{(?![\s\S]*let status: u16)/,
    `    println!("WIRE\\t{}\\t{}\\t{}", req.method, req.target.split('?').next().unwrap(), status);
    let header_block: String = {`,
  );
if (!adapted.includes('WIRE') || !adapted.includes('BPIM_SECRET')) throw Error('sender drift');
writeFileSync(http, adapted);
