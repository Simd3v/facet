import { ImageResponse } from "next/og";

export const alt = "Facet";
export const size = { width: 1200, height: 630 };
export const contentType = "image/png";

export default function OpenGraphImage() {
  return new ImageResponse(
    (
      <div
        style={{
          width: "100%",
          height: "100%",
          display: "flex",
          flexDirection: "column",
          justifyContent: "space-between",
          padding: "64px 72px",
          background: "#141512",
          color: "#f2f3ef",
          fontFamily: "ui-sans-serif, system-ui, sans-serif",
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: 20 }}>
          <div
            style={{
              width: 72,
              height: 72,
              borderRadius: 18,
              background: "#2a2c28",
              border: "2px solid #b6f04a",
              display: "flex",
              alignItems: "center",
              justifyContent: "center",
              position: "relative",
            }}
          >
            <div
              style={{
                width: 34,
                height: 34,
                border: "2px solid #f2f3ef",
                transform: "rotate(45deg)",
                display: "flex",
              }}
            />
            <div
              style={{
                position: "absolute",
                width: 14,
                height: 14,
                borderRadius: 999,
                background: "#b6f04a",
              }}
            />
          </div>
          <div style={{ fontSize: 56, fontWeight: 800, letterSpacing: "-0.04em" }}>Facet</div>
        </div>

        <div style={{ display: "flex", flexDirection: "column", gap: 18, maxWidth: 920 }}>
          <div
            style={{
              fontSize: 48,
              fontWeight: 700,
              letterSpacing: "-0.03em",
              lineHeight: 1.15,
            }}
          >
            Governed Postgres for AI tools
          </div>
          <div style={{ fontSize: 26, color: "#b7b9b1", lineHeight: 1.35 }}>
            Expose tables to agents without giving up permissions or control.
          </div>
        </div>

        <div style={{ display: "flex", color: "#8f9288", fontSize: 22 }}>
          <span style={{ color: "#b6f04a" }}>Open source · Apache-2.0</span>
        </div>
      </div>
    ),
    { ...size },
  );
}
