// Regenerate derived catalog assets from the checked-in KedrTM inventory.
const fs = require('node:fs');
const path = require('node:path');
const { execFileSync } = require('node:child_process');

const manager = path.resolve(__dirname, '..');
const installed = path.join(manager, 'assets', 'catalogs');

function buildArtifacts(output) {
  const windows = process.platform === 'win32';
  function linuxPath(local) {
    if (!windows) return local;
    const args = ['-d', 'Ubuntu', '--', 'wslpath', '-u', local.replaceAll('\\', '/')];
    return execFileSync('wsl', args, { encoding: 'utf8' }).trim();
  }
  function run(command, args) {
    if (windows) execFileSync('wsl', ['-d', 'Ubuntu', '--', command, ...args], { stdio: 'inherit' });
    else execFileSync(command, args, { stdio: 'inherit' });
  }

  const staging = linuxPath(output);
  const configured = process.env.KEDRTM_CATALOG_TOOL;
  if (configured) {
    const tool = windows && !configured.startsWith('/') ? linuxPath(path.resolve(configured)) : configured;
    run(tool, ['catalog-build-assets', staging]);
    return;
  }

  run('docker', [
    'run', '--rm', '-v', linuxPath(manager) + '/native/rust:/src:ro', '-v', staging + ':/assets',
    '-v', 'kedrtm-catalog-cargo:/cargo', '-v', 'kedrtm-catalog-target:/target',
    '-e', 'CARGO_HOME=/cargo', '-e', 'CARGO_TARGET_DIR=/target', '-w', '/src',
    'rust@sha256:a339861ae23e9abb272cea45dfafde21760d2ce6577a70f8a926153677902663',
    'cargo', 'run', '--locked', '--bin', 'kedrtm-rust', '--', 'catalog-build-assets', '/assets',
  ]);
}

function rebuild() {
  const assetDirectory = fs.realpathSync(path.dirname(installed));
  const work = fs.mkdtempSync(path.join(assetDirectory, '.catalog-inventory-'));
  if (path.dirname(fs.realpathSync(work)) !== assetDirectory) {
    throw Error('Inventory staging must stay in the assets directory');
  }
  const output = path.join(work, 'prepared');
  const backup = path.join(work, 'previous');
  let committed = false;
  try {
    fs.cpSync(installed, output, { recursive: true });
    buildArtifacts(output);

    fs.renameSync(installed, backup);
    try {
      fs.renameSync(output, installed);
      committed = true;
    } catch (error) {
      fs.renameSync(backup, installed);
      throw error;
    }
    const { catalogs } = JSON.parse(fs.readFileSync(path.join(installed, 'index.json'), 'utf8'));
    console.log(JSON.stringify({
      catalogs: catalogs.length,
      local: catalogs.filter(item => item.file).length,
      seeds: catalogs.filter(item => item.seed_file).length,
      downloaded: 0,
    }));
  } finally {
    if (committed || !fs.existsSync(backup)) fs.rmSync(work, { recursive: true, force: true });
  }
}

rebuild();
