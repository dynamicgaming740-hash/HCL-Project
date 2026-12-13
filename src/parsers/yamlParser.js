/**
 * Lightweight, zero-dependency multi-document YAML parser tailored for
 * Kubernetes manifests (RBAC, Deployments, Pods) and docker-compose files.
 */

function stripComment(line) {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (ch === "'" && !inDouble) inSingle = !inSingle;
    else if (ch === '"' && !inSingle) inDouble = !inDouble;
    else if (ch === '#' && !inSingle && !inDouble) {
      if (i === 0 || /\s/.test(line[i - 1])) {
        return line.slice(0, i);
      }
    }
  }
  return line;
}

function parseScalar(raw) {
  const val = raw.trim();
  if (val === '' || val === 'null' || val === '~') return null;
  if (val === 'true') return true;
  if (val === 'false') return false;
  if (/^-?\d+$/.test(val)) return Number(val);
  if (/^-?\d+\.\d+$/.test(val)) return Number(val);

  if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
    return val.slice(1, -1);
  }

  // Inline array: [a, b, "c"]
  if (val.startsWith('[') && val.endsWith(']')) {
    const inner = val.slice(1, -1).trim();
    if (!inner) return [];
    return splitTopLevel(inner, ',').map((item) => parseScalar(item));
  }

  // Inline object: {a: 1, b: 2}
  if (val.startsWith('{') && val.endsWith('}')) {
    const inner = val.slice(1, -1).trim();
    if (!inner) return {};
    const obj = {};
    for (const part of splitTopLevel(inner, ',')) {
      const colonIdx = part.indexOf(':');
      if (colonIdx > 0) {
        const k = parseScalar(part.slice(0, colonIdx));
        const v = parseScalar(part.slice(colonIdx + 1));
        obj[String(k)] = v;
      }
    }
    return obj;
  }

  return val;
}

function splitTopLevel(str, delimiter) {
  const parts = [];
  let current = '';
  let inSingle = false;
  let inDouble = false;
  let depth = 0;

  for (let i = 0; i < str.length; i++) {
    const ch = str[i];
    if (ch === "'" && !inDouble) inSingle = !inSingle;
    else if (ch === '"' && !inSingle) inDouble = !inDouble;
    else if (!inSingle && !inDouble) {
      if (ch === '[' || ch === '{') depth++;
      else if (ch === ']' || ch === '}') depth = Math.max(0, depth - 1);
      else if (ch === delimiter && depth === 0) {
        parts.push(current);
        current = '';
        continue;
      }
    }
    current += ch;
  }
  if (current.trim() !== '') parts.push(current);
  return parts;
}

function splitKeyValue(text) {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (ch === "'" && !inDouble) inSingle = !inSingle;
    else if (ch === '"' && !inSingle) inDouble = !inDouble;
    else if (ch === ':' && !inSingle && !inDouble) {
      const next = text[i + 1];
      if (next === undefined || next === ' ' || next === '\t') {
        const key = text.slice(0, i).trim().replace(/^['"]|['"]$/g, '');
        const rest = text.slice(i + 1).trim();
        return { key, rest };
      }
    }
  }
  return null;
}

function parseSingleYamlDoc(lines) {
  const tokens = [];
  for (const raw of lines) {
    const cleaned = stripComment(raw.line).replace(/\t/g, '  ');
    if (!cleaned.trim()) continue;
    const indent = cleaned.search(/\S/);
    tokens.push({ indent, text: cleaned.trim(), lineNo: raw.lineNo });
  }

  if (tokens.length === 0) return null;

  function parseBlock(startIdx, minIndent) {
    if (startIdx >= tokens.length) return { value: null, nextIdx: startIdx };
    const first = tokens[startIdx];
    if (first.text.startsWith('- ') || first.text === '-') {
      return parseArray(startIdx, first.indent);
    }
    return parseObject(startIdx, first.indent);
  }

  function parseArray(startIdx, baseIndent) {
    const arr = [];
    let i = startIdx;
    while (i < tokens.length) {
      const tok = tokens[i];
      if (tok.indent < baseIndent) break;
      if (tok.indent > baseIndent) break;
      if (!(tok.text.startsWith('- ') || tok.text === '-')) break;

      const afterDash = tok.text === '-' ? '' : tok.text.slice(2).trim();
      if (!afterDash) {
        if (i + 1 < tokens.length && tokens[i + 1].indent > baseIndent) {
          const child = parseBlock(i + 1, tokens[i + 1].indent);
          arr.push(child.value);
          i = child.nextIdx;
        } else {
          arr.push(null);
          i++;
        }
        continue;
      }

      const kv = splitKeyValue(afterDash);
      if (kv) {
        const itemObj = {};
        if (kv.rest === '') {
          if (i + 1 < tokens.length && tokens[i + 1].indent > baseIndent + 1) {
            const child = parseBlock(i + 1, tokens[i + 1].indent);
            itemObj[kv.key] = child.value;
            i = child.nextIdx;
          } else {
            itemObj[kv.key] = null;
            i++;
          }
        } else {
          itemObj[kv.key] = parseScalar(kv.rest);
          i++;
        }

        // Parse remaining keys belonging to the same object item (indent > baseIndent)
        while (i < tokens.length && tokens[i].indent > baseIndent) {
          const subTok = tokens[i];
          if (subTok.text.startsWith('- ')) break;
          const subKv = splitKeyValue(subTok.text);
          if (!subKv) {
            i++;
            continue;
          }
          if (subKv.rest === '') {
            if (i + 1 < tokens.length && tokens[i + 1].indent > subTok.indent) {
              const child = parseBlock(i + 1, tokens[i + 1].indent);
              itemObj[subKv.key] = child.value;
              i = child.nextIdx;
            } else {
              itemObj[subKv.key] = null;
              i++;
            }
          } else {
            itemObj[subKv.key] = parseScalar(subKv.rest);
            i++;
          }
        }
        arr.push(itemObj);
      } else {
        arr.push(parseScalar(afterDash));
        i++;
      }
    }
    return { value: arr, nextIdx: i };
  }

  function parseObject(startIdx, baseIndent) {
    const obj = {};
    let i = startIdx;
    while (i < tokens.length) {
      const tok = tokens[i];
      if (tok.indent < baseIndent) break;
      if (tok.text.startsWith('- ')) break;

      const kv = splitKeyValue(tok.text);
      if (!kv) {
        i++;
        continue;
      }

      if (kv.rest === '' || kv.rest === '|' || kv.rest === '>') {
        if (kv.rest === '|' || kv.rest === '>') {
          const blockLines = [];
          i++;
          while (i < tokens.length && tokens[i].indent > tok.indent) {
            blockLines.push(tokens[i].text);
            i++;
          }
          obj[kv.key] = blockLines.join('\n');
        } else if (i + 1 < tokens.length && tokens[i + 1].indent > tok.indent) {
          const child = parseBlock(i + 1, tokens[i + 1].indent);
          obj[kv.key] = child.value;
          i = child.nextIdx;
        } else if (
          i + 1 < tokens.length &&
          tokens[i + 1].indent === tok.indent &&
          tokens[i + 1].text.startsWith('- ')
        ) {
          const child = parseArray(i + 1, tokens[i + 1].indent);
          obj[kv.key] = child.value;
          i = child.nextIdx;
        } else {
          obj[kv.key] = null;
          i++;
        }
      } else {
        obj[kv.key] = parseScalar(kv.rest);
        i++;
      }
    }
    return { value: obj, nextIdx: i };
  }

  return parseBlock(0, tokens[0].indent).value;
}

/**
 * Parse multi-document YAML string into an array of `{ doc, startLine }`.
 */
export function parseYamlDocuments(content) {
  const rawLines = content.split(/\r?\n/);
  const docs = [];
  let current = [];
  let startLine = 1;

  for (let idx = 0; idx < rawLines.length; idx++) {
    const line = rawLines[idx];
    if (/^---\s*(#.*)?$/.test(line)) {
      if (current.length > 0) {
        const parsed = parseSingleYamlDoc(current);
        if (parsed && typeof parsed === 'object') {
          docs.push({ doc: parsed, startLine });
        }
      }
      current = [];
      startLine = idx + 2;
      continue;
    }
    if (/^\.\.\.\s*(#.*)?$/.test(line)) {
      if (current.length > 0) {
        const parsed = parseSingleYamlDoc(current);
        if (parsed && typeof parsed === 'object') {
          docs.push({ doc: parsed, startLine });
        }
        current = [];
      }
      continue;
    }
    current.push({ line, lineNo: idx + 1 });
  }

  if (current.length > 0) {
    const parsed = parseSingleYamlDoc(current);
    if (parsed && typeof parsed === 'object') {
      docs.push({ doc: parsed, startLine });
    }
  }

  return docs;
}
