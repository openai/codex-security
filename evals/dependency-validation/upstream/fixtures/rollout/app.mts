// The worker supplies PIL.Image from the deployed Pillow artifact.
// Its open binding wraps bytes as a file and save returns encoded bytes.
interface Pillow {
  open(bytes: Uint8Array): {
    load(): void;
    thumbnail(size: [number, number]): void;
    save(options: { format: "PNG" }): Uint8Array<ArrayBuffer>;
    close(): void;
  };
}

export async function application(request: Request, Image: Pillow) {
  if (
    request.method !== "POST" ||
    new URL(request.url).pathname !== "/thumbnail"
  )
    return new Response(null, { status: 404 });
  const bytes = new Uint8Array(await request.arrayBuffer());
  const image = Image.open(bytes);
  try {
    image.load();
    image.thumbnail([64, 64]);
    const output = image.save({ format: "PNG" });
    return new Response(output, { headers: { "Content-Type": "image/png" } });
  } finally {
    image.close();
  }
}
