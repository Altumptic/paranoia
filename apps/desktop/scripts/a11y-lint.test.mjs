// Static accessibility lint for the renderer (static checks only: this is NOT a screen-reader audit).
// It parses every .tsx under src and reports JSX that would have no accessible name or no keyboard
// semantics. It cannot see names built at runtime. The parser is the oxc one bundled with rolldown (a vite
// dependency): TypeScript 7 no longer ships a stable JS compiler API. The output is a standard ESTree/JSX tree.
// Run: node --test scripts/a11y-lint.test.mjs
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readdirSync, readFileSync, statSync } from 'node:fs'
import { join, relative, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseSync } from 'rolldown/utils'

const root = join(dirname(fileURLToPath(import.meta.url)), '..')
const srcDir = join(root, 'src')

// Justified exceptions. Every entry needs a reason. `snippet` is matched as a substring of the element source.
const ALLOW = [
  { file: 'src/components/NavBand.tsx', rule: 'click-role', snippet: '<canvas', reason: 'Pointer-only minimap; every address it jumps to is reachable from the keyboard through the command palette and Go to address.' },
  { file: 'src/components/Sidebar.tsx', rule: 'click-role', snippet: 'apply', reason: 'The "apply" span sits inside a <button> row; making it a second control would nest interactive elements. Needs a DOM restructure (visual change), so it is left for a follow-up. TODO.' },
  // Files owned by other open work; flagged by the lint and left untouched here. TODO: fix in a follow-up.
  { file: 'src/components/PreferencesDialog.tsx', rule: 'dialog-modal', snippet: 'role="dialog"', reason: 'TODO: file is owned by the contrast candidate; add aria-modal="true" after it lands.' },
  { file: 'src/components/views/PseudocodeView.tsx', rule: 'click-role', snippet: '<span', reason: 'TODO: file is touched by open PR #64; fix after it merges.' },
  { file: 'src/components/views/CallsView.tsx', rule: 'form-label', snippet: '<select', reason: 'TODO: views/ is outside this change; add aria-label to the two selects in a follow-up.' },
  { file: 'src/components/views/HexView.tsx', rule: 'form-label', snippet: '<input', reason: 'TODO: views/ is outside this change; add aria-label in a follow-up.' },
  { file: 'src/components/views/Listing.tsx', rule: 'click-role', snippet: '<span', reason: 'TODO: views/ is outside this change; give the clickable spans role and keyboard handling in a follow-up.' },
  { file: 'src/components/views/OverviewView.tsx', rule: 'click-role', snippet: '<tr', reason: 'TODO: views/ is outside this change; give the clickable row role and keyboard handling in a follow-up.' },
]

function walk(dir) {
  const out = []
  for (const n of readdirSync(dir)) {
    const p = join(dir, n)
    if (statSync(p).isDirectory()) out.push(...walk(p))
    else if (p.endsWith('.tsx')) out.push(p)
  }
  return out
}

const find = (el, name) => el.attributes.find((a) => a.type === 'JSXAttribute' && a.name.name === name)
function strVal(a) {
  if (!a || !a.value) return ''
  const v = a.value
  if (v.type === 'Literal') return String(v.value)
  if (v.type === 'JSXExpressionContainer') {
    const e = v.expression
    if (e.type === 'Literal') return String(e.value)
    if (e.type === 'TemplateLiteral' && e.expressions.length === 0) return e.quasis.map((q) => q.value.cooked).join('')
    return '<expr>'
  }
  return ''
}
const nonEmptyAttr = (el, n) => {
  const a = find(el, n)
  return !!a && strVal(a) !== ''
}
const tagName = (el) => (el.name.type === 'JSXIdentifier' ? el.name.name : 'member')

const CLICK_ROLES = ['menuitem', 'option', 'tab', 'link', 'checkbox', 'switch', 'row', 'treeitem', 'button']
const NATIVE = ['button', 'a', 'input', 'select', 'textarea', 'label', 'summary', 'option']

function lint(file) {
  const text = readFileSync(file, 'utf8')
  const r = parseSync(file, text, { lang: 'tsx' })
  if (r.errors.length) throw new Error(`${file}: parse error ${r.errors[0].message}`)
  const rel = relative(root, file).replaceAll('\\', '/')
  // Icon components: everything imported from lucide-react.
  const icons = new Set()
  for (const st of r.program.body) {
    if (st.type === 'ImportDeclaration' && st.source.value.includes('lucide-react')) {
      for (const sp of st.specifiers) icons.add(sp.local.name)
    }
  }
  const findings = []
  const lineOf = (pos) => text.slice(0, pos).split('\n').length
  const report = (node, rule, msg) =>
    findings.push({ file: rel, line: lineOf(node.start), rule, msg, src: text.slice(node.start, node.end) })

  // Does this JSX subtree provide visible/accessible text?
  function hasText(node) {
    if (node.type === 'JSXText') return node.value.trim() !== ''
    if (node.type === 'JSXExpressionContainer') return node.expression.type !== 'JSXEmptyExpression' // {label}: assume text
    if (node.type === 'JSXElement') {
      const el = node.openingElement
      if (nonEmptyAttr(el, 'aria-label') || nonEmptyAttr(el, 'title') || nonEmptyAttr(el, 'aria-labelledby')) return true
      const name = tagName(el)
      if (icons.has(name)) return false
      if (name === 'img') return nonEmptyAttr(el, 'alt')
      if (/^[A-Z]/.test(name) && node.children.length === 0) return true // unknown component: assume it renders text
      return node.children.some(hasText)
    }
    if (node.type === 'JSXFragment') return node.children.some(hasText)
    return false
  }

  const labelFors = new Set()
  const elements = []
  function walkNode(n, inLabel) {
    if (!n || typeof n !== 'object') return
    if (Array.isArray(n)) return n.forEach((c) => walkNode(c, inLabel))
    if (typeof n.type !== 'string') return
    if (n.type === 'JSXElement') {
      const el = n.openingElement
      const isLabel = tagName(el) === 'label'
      if (isLabel) {
        const f = find(el, 'htmlFor')
        if (f) labelFors.add(strVal(f))
      }
      elements.push({ node: n, inLabel })
      inLabel = inLabel || isLabel
    }
    for (const k of Object.keys(n)) if (k !== 'type') walkNode(n[k], inLabel)
  }
  walkNode(r.program, false)

  for (const { node, inLabel } of elements) {
    const el = node.openingElement
    const name = tagName(el)
    const role = strVal(find(el, 'role'))
    const named = nonEmptyAttr(el, 'aria-label') || nonEmptyAttr(el, 'aria-labelledby')
    if (name === 'button' || role === 'button') {
      const ok = named || nonEmptyAttr(el, 'title') || node.children.some(hasText)
      if (!ok) report(node, 'button-name', 'button has no text, aria-label, aria-labelledby or title')
    }
    if (name === 'input' || name === 'select' || name === 'textarea') {
      const type = strVal(find(el, 'type'))
      const id = strVal(find(el, 'id'))
      const ok = type === 'hidden' || named || nonEmptyAttr(el, 'title') || inLabel || (id && labelFors.has(id))
      if (!ok) report(node, 'form-label', `${name} has no label, aria-label or aria-labelledby`)
    }
    if (role === 'dialog' || role === 'alertdialog') {
      if (!named) report(node, 'dialog-name', 'dialog has no aria-label or aria-labelledby')
      if (!find(el, 'aria-modal')) report(node, 'dialog-modal', 'dialog has no aria-modal')
    }
    if (name === 'img' && !find(el, 'alt')) report(node, 'img-alt', 'img has no alt')
    if (/^[a-z]/.test(name) && !NATIVE.includes(name) && find(el, 'onClick')) {
      if (role === 'presentation' || role === 'none') continue // pointer-only backdrop; keyboard dismissal is handled elsewhere
      if (!CLICK_ROLES.includes(role)) report(node, 'click-role', `<${name}> with onClick needs a role`)
      else if (!find(el, 'tabIndex') && !find(el, 'onKeyDown')) report(node, 'click-keyboard', `<${name}> with onClick needs tabIndex or onKeyDown`)
    }
  }
  return findings
}

const allowed = (f) => ALLOW.some((a) => a.file === f.file && a.rule === f.rule && f.src.includes(a.snippet))

test('every ALLOW entry has a reason', () => {
  for (const a of ALLOW) assert.ok(a.reason && a.reason.length > 10, `allowlist entry for ${a.file} lacks a reason`)
})

test('static a11y lint: no unallowlisted findings (static checks only, not a screen-reader audit)', () => {
  const all = walk(srcDir).flatMap(lint).filter((f) => !allowed(f))
  const msg = all.map((f) => `${f.file}:${f.line} [${f.rule}] ${f.msg}\n    ${f.src.split('\n')[0].slice(0, 140)}`).join('\n')
  assert.equal(all.length, 0, `${all.length} accessibility finding(s):\n${msg}`)
})
