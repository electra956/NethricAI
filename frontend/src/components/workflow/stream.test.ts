import { describe, expect, it } from "vitest";
import { parseSse } from "./stream.ts";

describe("parseSse", () => {
  it("parses complete messages and keeps a partial remainder", () => {
    const { messages, rest } = parseSse(
      'retry: 2000\n\nid: 7\nevent: workflow\ndata: {"seq":7}\n\n: keepalive\n\nid: 8\nevent: workf',
    );
    expect(messages).toEqual([{ id: "7", event: "workflow", data: '{"seq":7}' }]);
    expect(rest).toBe("id: 8\nevent: workf");
  });

  it("handles CRLF, multi-line data and messages split across chunks", () => {
    const first = parseSse("id: 9\r\nevent: workflow\r\ndata: a\r\n");
    expect(first.messages).toHaveLength(0);
    const second = parseSse(first.rest + "data: b\r\n\r\n");
    expect(second.messages).toEqual([{ id: "9", event: "workflow", data: "a\nb" }]);
    expect(second.rest).toBe("");
  });

  it("recognises the server's reconnect hint", () => {
    const { messages } = parseSse('event: reconnect\ndata: {"after": 12}\n\n');
    expect(messages[0].event).toBe("reconnect");
  });
});
