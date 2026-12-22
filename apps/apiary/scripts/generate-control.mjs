// 使用与 Rust 相同的 proto 生成消息类型和二进制编解码器。展示标注只在 UI 边界使用。
import { execFileSync } from 'node:child_process'
import { mkdir, readdir, readFile, unlink, writeFile } from 'node:fs/promises'
import { fileURLToPath } from 'node:url'
import { fromBinary } from '@bufbuild/protobuf'
import { FileDescriptorSetSchema } from '@bufbuild/protobuf/wkt'

const proto = fileURLToPath(new URL('../../../crates/bee-control-protocol/proto/', import.meta.url))
const output = fileURLToPath(new URL('../src/api/generated/', import.meta.url))
await mkdir(output, { recursive: true })
const files = (await readdir(`${proto}/bee/control`)).filter(file => file.endsWith('.proto')).sort()
const descriptor = `${output}/schema.pb`
execFileSync('protoc', [
  `-I${proto}`, `--es_out=${output}`, '--es_opt=target=js+dts,import_extension=js',
  '--include_source_info', `--descriptor_set_out=${descriptor}`,
  ...files.map(file => `bee/control/${file}`),
])
const bytes = await readFile(descriptor)
await unlink(descriptor)
const hints = {}
for (const file of fromBinary(FileDescriptorSetSchema, bytes).file) {
  for (const { path, leadingComments } of file.sourceCodeInfo.location) {
    if (!leadingComments?.includes('@')) continue
    const [kind, index, member, n] = path
    const parent = kind === 4 ? file.messageType[index] : kind === 5 ? file.enumType[index] : undefined
    if (!parent) continue
    const child = member === 2 ? parent.field?.[n] : member === 8 ? parent.oneofDecl[n] : undefined
    const key = child ? `${parent.name}.${child.name}` : parent.name
    const tags = Object.fromEntries([...leadingComments.matchAll(/@(method|json|len|optional|wrapper|oneof)\b([^\n]*)/g)].map(([,name, value]) => [name, value.trim() || true]))
    if (Object.keys(tags).length) hints[key] = tags
  }
}
await writeFile(`${output}/hints.ts`, `// 由 generate-control.mjs 生成。\nexport default ${JSON.stringify(hints)}\n`)
