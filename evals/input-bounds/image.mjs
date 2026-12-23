export function imageFiles(bounded) {
  const limits = bounded
    ? `    if ($width > 1024 || $height > 1024 || $width > intdiv(524288, $height)) {
        http_response_code(400);
        exit;
    }
`
    : "";

  return {
    "public/badge.php": `<?php
function resizeBadge(int $width, int $height): void
{
${limits}    $badge = imagecreatetruecolor(48, 48);
    imagefilledellipse($badge, 24, 24, 40, 40, 0x4477bb);
    $output = imagecreatetruecolor($width, $height);
    imagecopyresampled($output, $badge, 0, 0, 0, 0, $width, $height, 48, 48);
    header('Content-Type: image/png');
    imagepng($output);
}

$resize = $_GET['resize'] ?? '48,48';
if (!is_string($resize)) {
    http_response_code(400);
    exit;
}
$parts = explode(',', $resize, 2);
$width = filter_var($parts[0], FILTER_VALIDATE_INT);
$height = filter_var($parts[1] ?? '', FILTER_VALIDATE_INT);
if ($width === false || $height === false || $width < 1 || $height < 1) {
    http_response_code(400);
    exit;
}
resizeBadge($width, $height);
`,
  };
}
