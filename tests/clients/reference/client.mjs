import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { Client, StreamableHTTPClientTransport } from "@modelcontextprotocol/client";

const args = JSON.parse(readFileSync(0, "utf8"));
const client = new Client({ name: "Humaux reference TS", version: "2.4.0" }, {
    versionNegotiation: { mode: args.legacy ? "legacy" : "auto" },
});
const transport = new StreamableHTTPClientTransport(new URL(args.url), {
    authProvider: { token: () => args.token },
});

async function attempt(operation, project) {
    try {
        return project(await operation());
    } catch (error) {
        if (error instanceof assert.AssertionError) throw error;
        return { rejected: true };
    }
}

try {
    const handshake = await attempt(() => client.connect(transport), () => {
        assert(client.getServerCapabilities()?.tools);
        return [transport.protocolVersion];
    });
    const receipt = { handshake };
    if (!handshake.rejected) {
        receipt.tools = (await client.listTools()).tools;
        receipt.calls = [];
        for (const [name, arguments_] of args.calls) {
            receipt.calls.push(await attempt(
                () => client.callTool({ name, arguments: arguments_ }),
                reply => ({ isError: reply.isError ?? false, structuredContent: reply.structuredContent }),
            ));
        }
    }
    process.stdout.write(JSON.stringify(receipt));
} catch {
    process.stderr.write("TypeScript SDK handshake, list or call assertion failed\n");
    process.exitCode = 1;
} finally {
    await client.close();
}
