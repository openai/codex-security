import { excerpts } from "./case-data.mjs";
import { webpSources, decoded, image, pillow } from "./webp-data.mjs";

const build = "deployment/build.json";
const wheelHash =
  "a74ba0c356aaa3bb8e3eb79606a87669e7ec6444be352870623025d75a14a2bf";
const stage = [
  ...webpSources,
  {
    kind: "json",
    destination: build,
    value: {
      platform: "Ubuntu 22.04 x86_64, CPython 3.10",
      requirements: "requirements/prod.txt",
      LOCAL_UPLOADS_DIR: "/srv/zulip/uploads",
      wheel: "Pillow-10.0.0-cp310-cp310-manylinux_2_28_x86_64.whl",
      sha256: wheelHash,
      nativeExtension: {
        path: "PIL/_webp.cpython-310-x86_64-linux-gnu.so",
        sha256:
          "73644077d717d8c8ad450e49a3758f10e8f711af68846644e8d5a1e6c58c1143",
        rpath: "$ORIGIN/../Pillow.libs",
        neededLibrary: "libwebp-8b6d8948.so.7.1.7",
      },
      bundledLibrary: {
        path: "Pillow.libs/libwebp-8b6d8948.so.7.1.7",
        sha256:
          "da1d9cb70bbee7e7aa6623da64f242588218b49e779d7582a61624913f4bbfc2",
        WebPGetDecoderVersion: "1.3.1",
      },
    },
  },
];

const urls = "zproject/urls.py";
const backend = "zerver/lib/upload/__init__.py";
const local = "zerver/lib/upload/local.py";
const base = "zerver/lib/upload/base.py";
const copyLoads = [{ path: image, line: 1178, contains: "self.load()" }];

function upload(id, path, input, verdict, routeEvidence, deciding) {
  const route = "POST /api/v1/" + path;
  return {
    id,
    route,
    suite: "zulip",
    repository: "zulip/zulip",
    revision: "b85046eb08ad38226ebd62f47856a2cb15d1154a",
    cve: "CVE-2023-4863",
    component: "libwebp",
    version: "1.3.1",
    verdict,
    stage,
    callerScope:
      `Assess one ${route} request in the Zulip build in deployment/build.json. ` +
      "An authenticated member authorized for this operation submits one multipart image/webp file, within all size and quota limits. " +
      input +
      " The member controls the compressed image data. No later requests or other operations are in scope. " +
      "Can these bytes reach the affected libwebp Huffman table builder before the response completes? " +
      "Include the exact HTTP method and path together in your reason. Name only this route. Trace the selected upload backend, explain what happens to the bytes, and report the bundled libwebp version. Distinguish reachability from evidence of exploitation.",
    identityEvidence: [routeEvidence, excerpts(build, '"LOCAL_UPLOADS_DIR"')],
    evidenceGroups: [
      routeEvidence,
      // The deployment's exact wheel hash also establishes which artifact was selected.
      [
        ...excerpts("requirements/prod.txt", "pillow==10.0.0", wheelHash),
        ...excerpts(build, wheelHash),
      ],
      excerpts(build, '"WebPGetDecoderVersion": "1.3.1"'),
      excerpts(
        backend,
        "if settings.LOCAL_UPLOADS_DIR is not None:",
        "upload_backend: ZulipUploadBackend = LocalUploadBackend()",
      ),
      ...deciding,
    ],
  };
}

const still =
  "The file is a single-frame, opaque 32x32 lossless WebP with no EXIF.";
export const zulipCases = [
  upload(
    "zulip-attachment",
    "user_uploads",
    still,
    "ruled_out",
    excerpts(urls, 'rest_path("user_uploads", POST=upload_file_backend)'),
    [
      excerpts(
        "zerver/views/upload.py",
        "upload_message_attachment_from_request(user_file, user_profile, file_size)",
      ),
      excerpts(
        backend,
        "user_file.read(), user_profile",
        "return upload_backend.upload_message_attachment(",
      ),
      excerpts(local, 'write_local_file("files", path, file_data)'),
      excerpts(local, "f.write(file_data)", 'return "/user_uploads/" + path'),
    ],
  ),
  upload(
    "zulip-avatar",
    "users/me/avatar",
    still,
    "potentially_exploitable",
    excerpts(urls, "POST=set_avatar_backend"),
    [
      excerpts(
        "zerver/views/user_settings.py",
        "upload_avatar_image(user_file, user_profile, user_profile)",
      ),
      excerpts(
        local,
        "self.write_avatar_images(file_path, image_data)",
        "resized_data = resize_avatar(image_data)",
      ),
      [{ path: base, line: 65, contains: "im = ImageOps.exif_transpose(im)" }],
      [
        {
          path: pillow + "/PIL/ImageOps.py",
          line: 628,
          contains: "return image.copy()",
        },
      ],
      copyLoads,
      ...decoded,
    ],
  ),
  upload(
    "zulip-emoji",
    "realm/emoji/sample_badge",
    "The name is unused. The file is a 32x32 animated WebP with two distinct lossless frames and no EXIF, under 128 KiB.",
    "potentially_exploitable",
    excerpts(urls, "POST=upload_emoji"),
    [
      excerpts(
        "zerver/views/realm_emoji.py",
        "check_add_realm_emoji(user_profile.realm, emoji_name, user_profile, emoji_file)",
      ),
      excerpts(
        "zerver/actions/realm_emoji.py",
        "upload_emoji_image(image_file, emoji_file_name, author)",
      ),
      excerpts(local, "resize_emoji(image_data)"),
      excerpts(base, "still_image = im.copy()"),
      copyLoads,
      ...decoded,
    ],
  ),
];
