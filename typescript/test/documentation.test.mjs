// Every public declaration of the package has a description, and every method of Core names its errors (CORE-205).
// The declarations that the package ships are checked.

import assert from 'node:assert/strict';
import { it } from 'node:test';
import { fileURLToPath } from 'node:url';
import ts from 'typescript';

it('documents every public declaration', () => {
  const file = fileURLToPath(new URL('../dist/index.d.ts', import.meta.url));
  const program = ts.createProgram([file], { target: ts.ScriptTarget.ESNext, moduleResolution: ts.ModuleResolutionKind.Bundler });
  const checker = program.getTypeChecker();
  const module = checker.getSymbolAtLocation(program.getSourceFile(file));
  const missing = [];
  // It cannot fail with an error of its own.
  const withoutErrors = ['Core.closeAllSessions'];
  let count = 0;

  const check = (symbol, name) => {
    count += 1;
    if (!ts.displayPartsToString(symbol.getDocumentationComment(checker)).trim()) missing.push(name);
  };
  for (const exported of checker.getExportsOfModule(module)) {
    const symbol = exported.flags & ts.SymbolFlags.Alias ? checker.getAliasedSymbol(exported) : exported;
    check(symbol, symbol.name);
    for (const members of [symbol.members, symbol.flags & ts.SymbolFlags.Class ? symbol.exports : undefined]) {
      for (const member of members?.values() ?? []) {
        const declaration = member.declarations?.[0];
        const hidden =
          !declaration ||
          member.name.startsWith('__') ||
          member.name === 'prototype' ||
          (ts.canHaveModifiers(declaration) &&
            ts.getModifiers(declaration)?.some((modifier) => modifier.kind === ts.SyntaxKind.PrivateKeyword)) ||
          (declaration.name && ts.isPrivateIdentifier(declaration.name));
        if (hidden) continue;
        const name = `${symbol.name}.${member.name}`;
        check(member, name);
        const method = member.flags & ts.SymbolFlags.Method && symbol.name === 'Core';
        const throws = member.getJsDocTags(checker).some((tag) => tag.name === 'throws');
        if (method && !throws && !withoutErrors.includes(name)) missing.push(`errors of ${name}`);
      }
    }
  }
  assert.ok(count > 40, `only ${count} declarations found`);
  assert.deepEqual(missing, []);
});
