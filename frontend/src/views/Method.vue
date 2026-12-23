<script setup>
import { meta } from '../api'

const MORE = {
  intake: 'Computes the hashes, measures the entropy of the raw bytes and guesses the vendor. Very high entropy everywhere means the image is probably encrypted.',
  unpack: 'Searches the whole image for SquashFS, JFFS2, CPIO, UBI, CramFS, uImage, LZMA, XZ, gzip, TAR and ZIP data and unpacks each part, again and again. Size limits stop decompression bombs.',
  inventory: 'Lists every file with its type and permissions, and reads the headers of all programs and libraries.',
  credentials: 'Reads account files, tests password hashes against public default passwords, and searches settings and web pages for stored passwords and tokens.',
  keys: 'Finds private keys, certificates and SSH host keys. Checks key size, signature and expiry date.',
  services: 'Follows the boot scripts to see which services start. Flags telnet, FTP, TFTP, SNMP with default names, and serial consoles without a login.',
  webcode: 'Follows web request data through PHP pages to system commands, file access and eval.',
  patterns: 'Runs YARA rules for known backdoors and debug code, groups notable files, and collects remote addresses.',
  components: 'Recognises third-party software by version strings. The result is the software bill of materials (SBOM).',
  binaries: 'Checks NX, stack canaries, PIE, RELRO and Fortify, lists unsafe functions, and ranks which program to open first.',
  cves: 'Compares each version with the ranges in the National Vulnerability Database, then adds EPSS and the CISA list of exploited vulnerabilities.',
  ghidra: 'Decompiles the top program and lists dangerous calls whose arguments are not fixed.',
  report: 'Calculates the score, applies the procurement checks and writes the reports.',
}
</script>

<template>
  <div class="stack doc">
    <h1>How FirmScope works</h1>
    <section class="panel pad stack"><h2>Steps</h2><dl><div v-for="s in meta.stages" :key="s.key"><dt>{{ s.title }}</dt><dd>{{ MORE[s.key] }}</dd></div></dl></section>
    <section class="panel pad stack"><h2>Risk score</h2><p>The score starts at 0, meaning no known risk. Each open finding takes away part of the remaining safety: 35% for critical, 14% for high, 5% for medium and 1% for low. Findings with less certainty count less. Marking a finding as a false positive or fixed updates the score.</p><p>The score helps to rank images. It is not a probability of being attacked.</p></section>
    <section class="panel pad stack"><h2>Use when buying devices</h2><p>The procurement checks turn the findings into a decision based on ETSI EN 303 645, the European baseline for consumer IoT. Default passwords, shared private keys, telnet at boot, command injection and vulnerabilities that are already exploited lead to a rejection. Other gaps become conditions for the contract, for example a date for updating old components.</p><p>"Not tested" means the image has nothing that the check can read, for example a web interface inside a compiled program. Test those points by hand.</p><p>Ask the supplier for a fix, scan the new version and compare the two scans.</p></section>
    <section class="panel pad stack"><h2>Use in development</h2><p>Run the same checks on every build, so problems are found before release. The command returns an error when a finding is at least as severe as the limit you set:</p><pre class="code">python3 -m firmscope.cli scan build/firmware.bin --fail-on high --out reports</pre><p>The SARIF file shows findings in GitHub code scanning. The SBOM can be stored with the release, so new vulnerabilities can be matched later without the image.</p></section>
    <section class="panel pad stack"><h2>Limits</h2><ul class="plain"><li>The analysis is static. Nothing in the image is run, so behaviour at run time is not seen.</li><li>Vulnerabilities are matched by version number. Vendors sometimes fix a problem without changing the version.</li><li>Encrypted images cannot be unpacked without the key.</li><li>Findings with low or medium confidence are leads for a manual check. Record your result in the review field.</li></ul></section>
    <section class="panel pad stack"><h2>Tools on this machine</h2><ul class="plain"><li v-for="(ok, t) in meta.tools" :key="t">{{ t }}: {{ ok ? 'installed' : 'not installed' }}</li></ul></section>
  </div>
</template>

<style scoped>
.doc { max-width: 860px; } .doc section { gap: 10px; } dl { display: grid; gap: 12px; } dl div { display: grid; grid-template-columns: 140px 1fr; gap: 12px; } dt { font-weight: 600; } .plain { display: grid; gap: 6px; list-style: disc; padding-left: 20px; }
@media (max-width: 560px) { dl div { grid-template-columns: 1fr; gap: 2px; } }
</style>
