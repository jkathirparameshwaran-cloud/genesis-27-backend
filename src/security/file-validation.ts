import path from "node:path";

export const MAX_PPTX_BYTES = 25 * 1024 * 1024; // 25 MB

const PPTX_MIME =
  "application/vnd.openxmlformats-officedocument.presentationml.presentation";
const PPT_MIME = "application/vnd.ms-powerpoint";

const ZIP_MAGIC = [0x50, 0x4b, 0x03, 0x04];
const OLE2_MAGIC = [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1];

function startsWithMagic(buffer: Buffer, magic: number[]): boolean {
  if (buffer.length < magic.length) return false;
  for (let i = 0; i < magic.length; i++) {
    if (buffer[i] !== magic[i]) return false;
  }
  return true;
}

export function sanitizeUploadFilename(originalName: string): string {
  const baseName = path.basename(originalName).replace(/\0/g, "");
  const cleaned = baseName
    .replace(/[^a-zA-Z0-9._-]/g, "_")
    .replace(/^\.+/, "");
  return cleaned.slice(0, 120) || "presentation.pptx";
}

export interface FileValidationResult {
  valid: boolean;
  error?: string;
  mimeType?: string;
  sanitizedName?: string;
  ext?: ".ppt" | ".pptx";
}

export function validatePresentationFile(
  buffer: Buffer,
  fileName: string
): FileValidationResult {
  if (!fileName || typeof fileName !== "string") {
    return { valid: false, error: "Missing presentation filename." };
  }

  const sanitizedName = sanitizeUploadFilename(fileName);
  const lower = sanitizedName.toLowerCase();

  if (buffer.length === 0) {
    return { valid: false, error: "Uploaded presentation file is empty." };
  }
  if (buffer.length > MAX_PPTX_BYTES) {
    return {
      valid: false,
      error: "Presentation file exceeds the 25 MB size limit.",
    };
  }

  if (lower.endsWith(".pptx")) {
    if (!startsWithMagic(buffer, ZIP_MAGIC) || buffer.length < 100) {
      return {
        valid: false,
        error:
          "Invalid .pptx file content. The uploaded file does not match the PowerPoint OpenXML binary format.",
      };
    }

    const asciiView = buffer.toString("latin1");
    const hasContentTypes = asciiView.includes("[Content_Types].xml");
    const hasPptFolder = asciiView.includes("ppt/");
    if (!hasContentTypes || !hasPptFolder) {
      return {
        valid: false,
        error:
          "Invalid .pptx archive: missing PowerPoint presentation structure.",
      };
    }

    if (asciiView.includes("vbaProject.bin")) {
      return {
        valid: false,
        error:
          "Macro-enabled presentations (VBA scripts) are not permitted for security reasons.",
      };
    }

    return {
      valid: true,
      mimeType: PPTX_MIME,
      sanitizedName,
      ext: ".pptx",
    };
  }

  if (lower.endsWith(".ppt")) {
    if (!startsWithMagic(buffer, OLE2_MAGIC) || buffer.length < 512) {
      return {
        valid: false,
        error:
          "Invalid .ppt file content. The uploaded file does not match the PowerPoint binary format.",
      };
    }

    return {
      valid: true,
      mimeType: PPT_MIME,
      sanitizedName,
      ext: ".ppt",
    };
  }

  return {
    valid: false,
    error: "Invalid file type. Only genuine .ppt or .pptx files are accepted.",
  };
}
