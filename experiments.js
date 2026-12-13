async function signatureDemo(edit) {
  const pair = await crypto.subtle.generateKey({name:'ECDSA', namedCurve:'P-256'}, false, ['sign','verify']);
  const algorithm = {name:'ECDSA', hash:'SHA-256'};
  const encode = value => new TextEncoder().encode(value);
  const signature = await crypto.subtle.sign(algorithm, pair.privateKey, encode('release 1'));
  const message = edit ? 'release 2' : 'release 1';
  const valid = await crypto.subtle.verify(algorithm, pair.publicKey, signature, encode(message));
  return message + (valid ? ' • Signature verified' : ' • Signature rejected');
}

const experiments = [
  form => signatureDemo(form.edit.checked),
  form => form.user.value && form.mfa.checked && form.user.value === form.owner.value
    ? 'Allowed • Verified owner' : 'Denied • Requires an identified owner with completed MFA',
  form => {
    const n = Number(form.size.value);
    const buffer = n <= 8 ? 'x'.repeat(n).padEnd(8,'.') : '........';
    return n + ' bytes • ' + (n <= 8 ? 'Accepted' : 'Rejected') + ' • ' + buffer + ' | GUARD!!!';
  },
  form => {
    const sample = 'MZ' + '\u0000'.repeat(8) + 'LAB_MARKER\u0000example.invalid\u0000';
    return 'Minimum length ' + form.minimum.value + ' • ' +
      (sample.match(/[ -~]+/g).filter(s => s.length >= Number(form.minimum.value)).join(' · ') || 'No matches');
  },
  form => {
    const extra = form.headers.checked ? 28 : 0;
    const ratio = (412 + extra) / (28 + extra);
    return (412 + extra) + ' / ' + (28 + extra) + ' = ' + ratio.toFixed(2) + '× • ' +
      (ratio >= 10 ? 'Flagged' : 'Below threshold');
  }
];

document.querySelectorAll('form').forEach((form, i) => {
  let revision = 0;
  async function update() {
    const current = ++revision;
    const result = form.querySelector('output');
    try {
      const value = await experiments[i](form.elements);
      if (current === revision) result.value = value;
    } catch {
      result.value = 'This demo needs a modern browser over HTTPS.';
    }
  }
  form.addEventListener('input', update);
  update();
});
