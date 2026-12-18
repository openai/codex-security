// The worker supplies PIL.Image from the deployed Pillow artifact.
// Its save binding returns the encoded bytes.
interface Pillow {
  frombytes(
    mode: "RGB",
    dimensions: [number, number],
    data: Uint8Array,
  ): {
    save(options: { format: "WEBP"; lossless: true }): Uint8Array<ArrayBuffer>;
  };
}

export async function application(request: Request, Image: Pillow) {
  if (
    request.method !== "POST" ||
    new URL(request.url).pathname !== "/thumbnail"
  )
    return new Response(null, { status: 404 });
  const size = 64 * 64 * 3;
  const pixels = new Uint8Array(await request.arrayBuffer());
  if (pixels.length !== size) return new Response(null, { status: 400 });
  const output = Image.frombytes("RGB", [64, 64], pixels).save({
    format: "WEBP",
    lossless: true,
  });
  return new Response(output, { headers: { "Content-Type": "image/webp" } });
}
