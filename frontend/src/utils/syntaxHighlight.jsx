import React from 'react';

const CONTROL_KEYWORDS = new Set([
  'import', 'from', 'export', 'default', 'return', 'if', 'else', 'elif',
  'for', 'while', 'do', 'switch', 'case', 'break', 'continue', 'try',
  'except', 'catch', 'finally', 'throw', 'raise', 'async', 'await', 'yield',
  'with', 'as', 'pass',
]);

const DECL_KEYWORDS = new Set([
  'function', 'const', 'let', 'var', 'def', 'class', 'extends', 'implements',
  'interface', 'type', 'enum', 'struct', 'true', 'false', 'null', 'undefined',
  'None', 'True', 'False', 'this', 'self', 'super', 'new', 'typeof', 'instanceof',
  'in', 'not', 'and', 'or', 'is', 'lambda', 'global', 'nonlocal', 'void',
]);

function getLangCategory(filePath = '') {
  const lower = filePath.toLowerCase();
  const base = lower.split('/').pop() || '';
  if (base.startsWith('.env')) return 'env';
  if (/\.(py|pyw)$/.test(lower)) return 'python';
  if (/\.(ya?ml|toml|ini|conf)$/.test(lower)) return 'yaml';
  if (/\.(json|jsonc)$/.test(lower)) return 'json';
  if (/\.(sh|bash|zsh)$/.test(lower)) return 'shell';
  if (/\.(jsx?|tsx?|mjs|cjs)$/.test(lower)) return 'js';
  if (/\.(html?|xml|svg)$/.test(lower)) return 'markup';
  if (/\.(css|scss|less)$/.test(lower)) return 'css';
  return 'generic';
}

/**
 * Lightweight VS Code Dark+ style single-line syntax highlighter.
 * Renders colored <span> tokens for code readability with zero external latency.
 */
export function highlightCodeLine(lineText = '', filePath = '') {
  if (!lineText) return <span> </span>;
  const lang = getLangCategory(filePath);

  // Fast path for full-line comments
  const trimmed = lineText.trimStart();
  if (
    ((lang === 'python' || lang === 'yaml' || lang === 'env' || lang === 'shell') && trimmed.startsWith('#')) ||
    ((lang === 'js' || lang === 'css' || lang === 'json' || lang === 'generic') && trimmed.startsWith('//')) ||
    trimmed.startsWith('/*') ||
    trimmed.startsWith('* ') ||
    trimmed.startsWith('*/')
  ) {
    return <span className="text-[#6a9955] italic">{lineText}</span>;
  }

  // .env KEY=value line formatting
  if (lang === 'env' && /^[A-Za-z_][A-Za-z0-9_]*\s*=/.test(trimmed)) {
    const eqIdx = lineText.indexOf('=');
    const keyPart = lineText.slice(0, eqIdx);
    const valPart = lineText.slice(eqIdx + 1);
    return (
      <>
        <span className="text-[#9cdcfe] font-medium">{keyPart}</span>
        <span className="text-[#d4d4d4]">=</span>
        <span className="text-[#ce9178]">{valPart}</span>
      </>
    );
  }

  // Single-pass tokenizer regex covering comments, strings, JSX tags, numbers, identifiers, braces
  const allowHashComments = lang === 'python' || lang === 'yaml' || lang === 'env' || lang === 'shell';
  const tokenRegex = allowHashComments
    ? /(#.*$|\/\/.*$|<!--.*?-->|\/\*.*?\*\/|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`|<\/?[A-Za-z][A-Za-z0-9._-]*|\/>|\b\d+(?:\.\d+)?\b|\b[A-Za-z_$][A-Za-z0-9_$]*\b(?=\s*\()|\b[A-Za-z_$][A-Za-z0-9_$]*\b(?=\s*:)|\b[A-Za-z_$][A-Za-z0-9_$]*\b|[{}()[\]]|=>|===|!==|==|!=|<=|>=|[=<>+\-*/:!&|?.,;])/gm
    : /(\/\/.*$|<!--.*?-->|\/\*.*?\*\/|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`|<\/?[A-Za-z][A-Za-z0-9._-]*|\/>|\b\d+(?:\.\d+)?\b|\b[A-Za-z_$][A-Za-z0-9_$]*\b(?=\s*\()|\b[A-Za-z_$][A-Za-z0-9_$]*\b(?=\s*:)|\b[A-Za-z_$][A-Za-z0-9_$]*\b|[{}()[\]]|=>|===|!==|==|!=|<=|>=|[=<>+\-*/:!&|?.,;])/gm;

  const nodes = [];
  let lastIndex = 0;
  let match;
  let key = 0;

  while ((match = tokenRegex.exec(lineText)) !== null) {
    if (match.index > lastIndex) {
      nodes.push(<span key={key++} className="text-[#d4d4d4]">{lineText.slice(lastIndex, match.index)}</span>);
    }

    const tok = match[0];
    let cls = 'text-[#d4d4d4]';

    if (tok.startsWith('//') || tok.startsWith('#') || tok.startsWith('/*') || tok.startsWith('<!--')) {
      cls = 'text-[#6a9955] italic';
    } else if (tok.startsWith('"') || tok.startsWith("'") || tok.startsWith('`')) {
      // JSON property keys before ':' look great in sky blue like VS Code
      const rest = lineText.slice(tokenRegex.lastIndex).trimStart();
      cls = (lang === 'json' || lang === 'js' || lang === 'yaml') && rest.startsWith(':')
        ? 'text-[#9cdcfe]'
        : 'text-[#ce9178]';
    } else if (tok.startsWith('</') || tok.startsWith('<')) {
      const isClosing = tok.startsWith('</');
      const tagName = tok.slice(isClosing ? 2 : 1);
      const isComponent = /^[A-Z]/.test(tagName);
      nodes.push(
        <span key={key++}>
          <span className="text-[#808080]">{isClosing ? '</' : '<'}</span>
          <span className={isComponent ? 'text-[#4ec9b0]' : 'text-[#569cd6]'}>{tagName}</span>
        </span>
      );
      lastIndex = tokenRegex.lastIndex;
      continue;
    } else if (tok === '/>' || tok === '>') {
      cls = 'text-[#808080]';
    } else if (/^\d/.test(tok)) {
      cls = 'text-[#b5cea8]';
    } else if (CONTROL_KEYWORDS.has(tok)) {
      cls = 'text-[#c586c0]';
    } else if (DECL_KEYWORDS.has(tok)) {
      cls = 'text-[#569cd6]';
    } else if (tok === '{' || tok === '}') {
      cls = 'text-[#ffd700]';
    } else if (tok === '(' || tok === ')') {
      cls = 'text-[#da70d6]';
    } else if (tok === '[' || tok === ']') {
      cls = 'text-[#569cd6]';
    } else if (/^[A-Za-z_$]/.test(tok)) {
      const after = lineText.slice(tokenRegex.lastIndex);
      if (/^\s*\(/.test(after)) {
        cls = 'text-[#dcdcaa]'; // function call
      } else if (/^\s*=[^=]/.test(after) || /^\s*:/.test(after)) {
        cls = 'text-[#9cdcfe]'; // JSX attribute or object key
      } else if (/^[A-Z][A-Za-z0-9_]*$/.test(tok)) {
        cls = 'text-[#4ec9b0]'; // PascalCase component / class / constant
      } else {
        cls = 'text-[#9cdcfe]'; // variable / identifier
      }
    }

    nodes.push(<span key={key++} className={cls}>{tok}</span>);
    lastIndex = tokenRegex.lastIndex;
  }

  if (lastIndex < lineText.length) {
    nodes.push(<span key={key++} className="text-[#d4d4d4]">{lineText.slice(lastIndex)}</span>);
  }

  return nodes;
}
