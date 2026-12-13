import fs from 'node:fs/promises';
import path from 'node:path';

const IGNORED_DIRS = new Set([
  'node_modules',
  '.permguard-backups',
  '.next',
  'dist',
  'build',
  '.venv',
  'venv',
  '__pycache__'
]);

const IGNORED_GIT_SUBDIRS = new Set(['objects', 'refs', 'logs', 'hooks', 'info', 'packed-refs']);

/**
 * Recursively collect files inside rootDir, safely skipping heavy/backup folders.
 */
export async function walkWorkspace(rootDir, maxFiles = 2000) {
  const results = [];
  const absRoot = path.resolve(rootDir);

  async function walk(currentDir) {
    if (results.length >= maxFiles) return;
    let entries;
    try {
      entries = await fs.readdir(currentDir, { withFileTypes: true });
    } catch {
      return;
    }

    for (const entry of entries) {
      if (results.length >= maxFiles) break;
      const fullPath = path.join(currentDir, entry.name);
      const relPath = path.relative(absRoot, fullPath).replace(/\\/g, '/');

      if (entry.isDirectory()) {
        if (IGNORED_DIRS.has(entry.name)) continue;
        // Skip generated sample-workspace when scanning a parent repo root
        if (entry.name === 'sample-workspace' && currentDir === absRoot) continue;
        // Skip internal .git storage dirs, but allow .git/config inspection
        if (path.basename(currentDir) === '.git' && IGNORED_GIT_SUBDIRS.has(entry.name)) {
          continue;
        }
        await walk(fullPath);
      } else if (entry.isFile()) {
        results.push({
          filePath: fullPath,
          relativePath: relPath,
          name: entry.name,
          ext: path.extname(entry.name).toLowerCase()
        });
      }
    }
  }

  await walk(absRoot);
  return results;
}

/**
 * Recursively collect directories inside rootDir, skipping ignored internal dirs.
 */
export async function walkDirectories(rootDir, maxDirs = 500) {
  const dirs = [];
  const absRoot = path.resolve(rootDir);

  async function walk(currentDir) {
    if (dirs.length >= maxDirs) return;
    let entries;
    try {
      entries = await fs.readdir(currentDir, { withFileTypes: true });
    } catch {
      return;
    }

    for (const entry of entries) {
      if (dirs.length >= maxDirs) break;
      if (!entry.isDirectory()) continue;
      if (IGNORED_DIRS.has(entry.name) || entry.name === '.git') continue;
      if (entry.name === 'sample-workspace' && currentDir === absRoot) continue;
      const fullPath = path.join(currentDir, entry.name);
      const relPath = path.relative(absRoot, fullPath).replace(/\\/g, '/');
      dirs.push({
        dirPath: fullPath,
        relativePath: relPath,
        name: entry.name
      });
      await walk(fullPath);
    }
  }

  await walk(absRoot);
  return dirs;
}

/**
 * Find the 1-based line number of the first occurrence of a substring or regex in text.
 */
export function findLineNumber(content, matcher, startIndex = 0) {
  if (!content) return 1;
  let idx = -1;
  if (typeof matcher === 'string') {
    idx = content.indexOf(matcher, startIndex);
  } else if (matcher instanceof RegExp) {
    const slice = content.slice(startIndex);
    const match = matcher.exec(slice);
    if (match) idx = startIndex + match.index;
  }
  if (idx < 0) return 1;
  return content.slice(0, idx).split(/\r?\n/).length;
}
