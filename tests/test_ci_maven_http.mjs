import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { once } from 'node:events';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { join } from 'node:path';

const phase = process.argv[2];
assert(phase === 'throttle' || phase === 'restored');
const root = join(process.env.RUNNER_TEMP, 'maven-retry-test');
const repository = join(root, 'repository');
const parents = ['cached-parent', 'throttled-parent'];
const group = 'ouf.ci.fixture';
const artifactPath = (name) => `ouf/ci/fixture/${name}/1/${name}-1.pom`;
const pom = (name, parent = '', modules = '') => `<project>
  <modelVersion>4.0.0</modelVersion>
  ${parent}
  <groupId>${group}</groupId><artifactId>${name}</artifactId><version>1</version>
  <packaging>pom</packaging>
  ${modules}
</project>`;

await mkdir(root, { recursive: true });
await writeFile(join(root, 'pom.xml'), pom('reactor', '', `<modules>
  ${parents.map((name) => `<module>${name}</module>`).join('')}
</modules>`));
for (const name of parents) {
  await mkdir(join(root, name), { recursive: true });
  await writeFile(join(root, name, 'pom.xml'), pom(`${name}-module`, `<parent>
    <groupId>${group}</groupId><artifactId>${name}</artifactId><version>1</version>
    <relativePath/>
  </parent>`));
}

const cachedPath = artifactPath(parents[0]);
const throttledPath = artifactPath(parents[1]);
const servedParent = phase === 'throttle' ? parents[0] : parents[1];
const servedPath = artifactPath(servedParent);
const servedPom = pom(servedParent);
const attempts = [];
let cachedRequests = 0;
const server = createServer((request, response) => {
  const path = request.url.slice(1);
  if (path === cachedPath) cachedRequests += 1;
  if (phase === 'throttle' && path === throttledPath) {
    attempts.push(performance.now());
    response.writeHead(attempts.length <= 2 ? 429 : 404).end();
    return;
  }

  if (path === servedPath) {
    response.writeHead(200).end(servedPom);
    return;
  }
  if (path === `${servedPath}.sha1`) {
    response.writeHead(200).end(createHash('sha1').update(servedPom).digest('hex'));
    return;
  }
  response.writeHead(404).end();
});

if (phase === 'restored') {
  assert.equal(await readFile(join(repository, cachedPath), 'utf8'), pom(parents[0]));
}

server.listen(0, '127.0.0.1');
try {
  await once(server, 'listening');
  await writeFile(join(root, 'settings.xml'), `<settings><mirrors><mirror>
    <id>fixture</id><mirrorOf>*</mirrorOf><url>http://127.0.0.1:${server.address().port}/</url>
  </mirror></mirrors></settings>`);
  const build = spawn('bash', [
    '.github/actions/maven-build/build.sh', join(root, `${phase}-state`),
    'mvn -B -ntp -U -s "$OUF_MAVEN_HTTP_ROOT/settings.xml" -f "$OUF_MAVEN_HTTP_ROOT/pom.xml" '
      + '-Dmaven.repo.local="$OUF_MAVEN_HTTP_ROOT/repository" validate',
  ], {
    env: {
      ...process.env,
      GITHUB_RUN_ATTEMPT: '1',
      GITHUB_OUTPUT: join(root, `${phase}-output`),
      OUF_MAVEN_HTTP_ROOT: root.replaceAll('\\', '/'),
    },
    stdio: 'inherit',
    timeout: 60_000,
  });
  const [status] = await once(build, 'close');
  if (phase === 'throttle') {
    assert.equal(status, 1, 'the final HTTP 404 must stop the build');
    assert.equal(attempts.length, 3, 'Maven must retry each HTTP 429');
    const firstDelay = attempts[1] - attempts[0];
    const secondDelay = attempts[2] - attempts[1];
    assert(firstDelay >= 4_900 && secondDelay >= 9_900,
      `expected increasing fallback delays, observed ${firstDelay} ms and ${secondDelay} ms`);
    assert.equal(await readFile(join(repository, cachedPath), 'utf8'), pom(parents[0]));
    await assert.rejects(readFile(join(repository, throttledPath)), { code: 'ENOENT' });
  } else {
    assert.equal(status, 0, 'Maven must complete with the restored cache');
    assert.equal(cachedRequests, 0, 'Maven requested an already cached parent');
    assert.equal(await readFile(join(repository, throttledPath), 'utf8'), pom(parents[1]));
  }
} finally {
  server.close();
}
