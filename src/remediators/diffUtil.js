/**
 * Compute a clean line-by-line diff between original and modified text.
 */
export function computeLineDiff(beforeText, afterText) {
  const a = (beforeText || '').split(/\r?\n/);
  const b = (afterText || '').split(/\r?\n/);

  // LCS matrix for accurate small-to-medium config diffs
  const m = a.length;
  const n = b.length;

  // Fallback for very large files (>800 lines)
  if (m * n > 400000) {
    const lines = [];
    const maxLen = Math.max(m, n);
    for (let i = 0; i < maxLen; i++) {
      if (a[i] === b[i]) {
        lines.push({ type: 'context', oldLine: i + 1, newLine: i + 1, text: a[i] ?? '' });
      } else {
        if (i < m) lines.push({ type: 'remove', oldLine: i + 1, newLine: null, text: a[i] });
        if (i < n) lines.push({ type: 'add', oldLine: null, newLine: i + 1, text: b[i] });
      }
    }
    return lines;
  }

  const dp = Array.from({ length: m + 1 }, () => new Uint32Array(n + 1));
  for (let i = m - 1; i >= 0; i--) {
    for (let j = n - 1; j >= 0; j--) {
      if (a[i] === b[j]) dp[i][j] = dp[i + 1][j + 1] + 1;
      else dp[i][j] = dp[i + 1][j] >= dp[i][j + 1] ? dp[i + 1][j] : dp[i][j + 1];
    }
  }

  const diff = [];
  let i = 0;
  let j = 0;
  while (i < m && j < n) {
    if (a[i] === b[j]) {
      diff.push({ type: 'context', oldLine: i + 1, newLine: j + 1, text: a[i] });
      i++;
      j++;
    } else if (dp[i + 1][j] >= dp[i][j + 1]) {
      diff.push({ type: 'remove', oldLine: i + 1, newLine: null, text: a[i] });
      i++;
    } else {
      diff.push({ type: 'add', oldLine: null, newLine: j + 1, text: b[j] });
      j++;
    }
  }
  while (i < m) {
    diff.push({ type: 'remove', oldLine: i + 1, newLine: null, text: a[i] });
    i++;
  }
  while (j < n) {
    diff.push({ type: 'add', oldLine: null, newLine: j + 1, text: b[j] });
    j++;
  }

  return diff;
}

/**
 * Filter full diff down to changed lines + surrounding context window.
 */
export function compactDiff(diffLines, contextSize = 3) {
  const changedIndices = new Set();
  diffLines.forEach((entry, idx) => {
    if (entry.type !== 'context') {
      for (let k = Math.max(0, idx - contextSize); k <= Math.min(diffLines.length - 1, idx + contextSize); k++) {
        changedIndices.add(k);
      }
    }
  });

  if (changedIndices.size === 0) return [];

  const result = [];
  let prev = -1;
  for (let idx = 0; idx < diffLines.length; idx++) {
    if (!changedIndices.has(idx)) continue;
    if (prev !== -1 && idx > prev + 1) {
      result.push({ type: 'hunk', text: '...' });
    }
    result.push(diffLines[idx]);
    prev = idx;
  }
  return result;
}
