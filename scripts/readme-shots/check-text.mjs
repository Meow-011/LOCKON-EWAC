// Is anything private on this machine in a text? Reads it on stdin, prints only counts.
//
//     <text> | node scripts/readme-shots/check-text.mjs [--addresses]
//
// It looks for what drive.mjs redacts: the joined Wi-Fi networks' names, this
// computer's name, the user's name, and this machine's own addresses and MACs,
// and with --addresses every address as well. report_spread.py runs it on the
// pages it is about to render.
//
// Exit 0: nothing found. 1: something found. 2: the check could not run.
import { privateStrings, scrubText } from './preview.mjs';

const chunks = [];
for await (const chunk of process.stdin) chunks.push(chunk);
const text = Buffer.concat(chunks).toString('utf8');

let secrets;
try {
  secrets = privateStrings();
} catch (e) {
  console.error(e.message);
  process.exit(2);
}
const found = scrubText(text, secrets, process.argv.includes('--addresses'));
console.log(`${found.names} name(s) and ${found.addresses} address(es) found`);
process.exit(found.names || found.addresses ? 1 : 0);
