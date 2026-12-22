// Prints the error code tables of the user docs from the enums in errors.ts:
//   node scripts/error-codes.ts > error-codes.md
import fs from "node:fs";

import ts from "typescript";

const path = new URL("../src/webcat/interfaces/errors.ts", import.meta.url);
const source = ts.createSourceFile(
  "errors.ts",
  fs.readFileSync(path, "utf8"),
  ts.ScriptTarget.Latest,
  true,
);

function doc(node: ts.Node): string {
  return ts
    .getJSDocCommentsAndTags(node)
    .filter(ts.isJSDoc)
    .map((jsdoc) => ts.getTextOfJSDocComment(jsdoc.comment) ?? "")
    .join(" ")
    .replace(
      /\{@link\s+([^}|]+?)\s*(?:\|\s*([^}]+?))?\s*\}/g,
      (_, t, l) => l ?? t,
    )
    .replace(/\s+/g, " ")
    .trim();
}

for (const statement of source.statements) {
  if (!ts.isEnumDeclaration(statement)) continue;
  const name = statement.name.text
    .replace(/^WebcatError/, "")
    .replace(/([a-z])([A-Z])/g, (_, a, b) => `${a} ${b.toLowerCase()}`);
  console.log(
    `#### ${name} errors\n\n| Error code | Description |\n| --- | --- |`,
  );
  for (const member of statement.members) {
    const code = (member.initializer as ts.StringLiteral).text;
    console.log(`| \`${code}\` | ${doc(member)} |`);
  }
  console.log();
}
