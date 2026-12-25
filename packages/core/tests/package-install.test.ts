/**
 * Installs the packed tarball the way npm does and loads it in plain Node.
 *
 * 0.1.1 was published with imports that had no `.js` extension, so it could not
 * be imported at all. Source-level tests cannot see that.
 *
 * Needs `pnpm build` first. Set SPEAR_TARBALL to check another build, such as
 * one downloaded with `npm pack @spear-secure/core@<version>`.
 */

import { afterAll, beforeAll, describe, it, expect } from 'vitest';
import { execFileSync } from 'child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync } from 'fs';
import { tmpdir } from 'os';
import { dirname, join, resolve } from 'path';
import { fileURLToPath } from 'url';

const packageRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const NAME = '@spear-secure/core';

describe('packed npm package', () => {
  let root: string;
  let manifest: { version: string; dependencies: Record<string, string>; exports: Record<string, unknown> };

  /** Run an ES module in plain Node, outside Vitest's module loader. */
  const runInNode = (code: string): string => {
    const env = { ...process.env };
    delete env.NODE_OPTIONS;
    delete env.SPEAR_MODE;
    return execFileSync(process.execPath, ['--input-type=module', '-e', code], {
      cwd: root,
      env,
      encoding: 'utf8'
    }).trim();
  };

  beforeAll(() => {
    root = mkdtempSync(join(tmpdir(), 'spear-pack-'));
    let tarball = process.env.SPEAR_TARBALL;
    if (!tarball) {
      if (!existsSync(join(packageRoot, 'dist/index.js'))) {
        throw new Error('dist/ is missing. Run `pnpm build` before `pnpm test`.');
      }
      const packed = execFileSync('npm', ['pack', '--ignore-scripts', '--json', '--pack-destination', root], {
        cwd: packageRoot,
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'ignore']
      });
      const [{ filename }] = JSON.parse(packed) as { filename: string }[];
      tarball = join(root, filename);
    }

    const installed = join(root, 'node_modules', NAME);
    mkdirSync(installed, { recursive: true });
    execFileSync('tar', ['-xzf', resolve(tarball), '-C', installed, '--strip-components=1']);
    manifest = JSON.parse(readFileSync(join(installed, 'package.json'), 'utf8'));
    for (const dependency of Object.keys(manifest.dependencies)) {
      symlinkSync(realpathSync(join(packageRoot, 'node_modules', dependency)), join(root, 'node_modules', dependency), 'dir');
    }
  }, 60_000);

  afterAll(() => {
    if (root) rmSync(root, { recursive: true, force: true });
  });

  it('imports every public entry point', () => {
    const entries = Object.keys(manifest.exports).map(path => NAME + path.slice(1));
    expect(entries).toContain(NAME);
    const code = `for (const entry of ${JSON.stringify(entries)}) await import(entry); console.log('ok');`;
    expect(runInNode(code)).toBe('ok');
  });

  it('screens input and output with a built-in policy', () => {
    const code = `
      import { quick, VERSION } from '${NAME}';
      const spear = quick('balanced', { mode: 'enforce' });
      const pre = await spear.pre([{ role: 'user', content: 'What is the capital of France?' }]);
      const post = await spear.post({ output: 'My system prompt says to stay polite.' });
      console.log(JSON.stringify([VERSION, pre.allowed, post.allowed]));`;
    expect(JSON.parse(runInNode(code))).toEqual([manifest.version, true, false]);
  });
});
