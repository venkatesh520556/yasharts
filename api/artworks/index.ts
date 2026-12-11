
import type { VercelRequest, VercelResponse } from '@vercel/node';
import crypto from 'node:crypto';
import { supabase } from '../_lib/supabase.js';
import { verifyAdminToken } from '../_lib/auth.js';

const MAX_IMAGE_SIZE = 5 * 1024 * 1024;

function isValidHex(value: unknown): value is string {
  return typeof value === 'string' && /^#[0-9a-fA-F]{6}$/.test(value);
}

export default async function handler(
  req: VercelRequest,
  res: VercelResponse
) {
  // GET: Fetch all artworks
  if (req.method === 'GET') {
    try {
      const { data, error } = await supabase
        .from('artworks')
        .select(
          'id, title, set_name, price_type, aspect, color1, color2, description, created_at'
        )
        .order('id', { ascending: true });

      if (error) throw error;

      return res.status(200).json(
        (data || []).map((row) => ({
          customId: row.id,
          t: row.title,
          s: row.set_name,
          p: row.price_type,
          a: row.aspect,
          c: [row.color1, row.color2],
          d: row.description,
          img: `/api/artworks/${row.id}/image`,
          x: 1,
          createdAt: row.created_at,
        }))
      );
    } catch (error) {
      console.error('Artwork fetch error:', error);
      return res.status(500).json({
        error: 'Unable to fetch artworks.',
      });
    }
  }

  // Only GET and POST are supported
  if (req.method !== 'POST') {
    return res.status(405).json({
      error: 'Method not allowed.',
    });
  }

  // Verify admin authentication
  if (!verifyAdminToken(req.headers.authorization)) {
    return res.status(401).json({
      error: 'Unauthorized.',
    });
  }

  // Read request fields
  const rawTitle =
    typeof req.body?.title === 'string'
      ? req.body.title.trim()
      : '';

  const rawSet =
    typeof req.body?.setName === 'string'
      ? req.body.setName.trim()
      : '';

  const priceType =
    req.body?.priceType === 'Premium'
      ? 'Premium'
      : 'Free';

  const rawAspect = Number(req.body?.aspect);

  const rawDescription =
    typeof req.body?.description === 'string'
      ? req.body.description.trim()
      : '';

  const colors = Array.isArray(req.body?.colors)
    ? req.body.colors
    : [];

  const imageDataUrl =
    typeof req.body?.imageDataUrl === 'string'
      ? req.body.imageDataUrl
      : '';

  // Validate title
  if (!rawTitle || rawTitle.length > 80) {
    return res.status(400).json({
      error: 'Title must be 1 to 80 characters.',
    });
  }

  // Validate set name
  if (!rawSet || rawSet.length > 50) {
    return res.status(400).json({
      error: 'Set name must be 1 to 50 characters.',
    });
  }

  // Validate artwork properties
  const aspect =
    Number.isFinite(rawAspect) &&
    rawAspect >= 0.2 &&
    rawAspect <= 5
      ? rawAspect
      : 0.75;

  const color1 = isValidHex(colors[0])
    ? colors[0]
    : '#1c1c20';

  const color2 = isValidHex(colors[1])
    ? colors[1]
    : '#0e0e10';

  const description =
    rawDescription.slice(0, 300) || rawTitle;

  // Validate image data URL
  const match = imageDataUrl.match(
    /^data:(image\/(?:jpeg|png|webp));base64,([A-Za-z0-9+/]+={0,2})$/
  );

  if (!match) {
    return res.status(400).json({
      error: 'Invalid image file. Use JPEG, PNG, or WebP up to 5 MB.',
    });
  }

  const mimeType = match[1];
  const imageBuffer = Buffer.from(match[2], 'base64');

  if (
    imageBuffer.length === 0 ||
    imageBuffer.length > MAX_IMAGE_SIZE
  ) {
    return res.status(400).json({
      error: 'Invalid image file. Use JPEG, PNG, or WebP up to 5 MB.',
    });
  }

  // Verify actual image signature
  const isJpeg =
    mimeType === 'image/jpeg' &&
    imageBuffer.length >= 3 &&
    imageBuffer[0] === 0xff &&
    imageBuffer[1] === 0xd8 &&
    imageBuffer[2] === 0xff;

  const isPng =
    mimeType === 'image/png' &&
    imageBuffer.length >= 8 &&
    imageBuffer.subarray(0, 8).equals(
      Buffer.from([137, 80, 78, 71, 13, 10, 26, 10])
    );

  const isWebp =
    mimeType === 'image/webp' &&
    imageBuffer.length >= 12 &&
    imageBuffer.toString('ascii', 0, 4) === 'RIFF' &&
    imageBuffer.toString('ascii', 8, 12) === 'WEBP';

  if (!isJpeg && !isPng && !isWebp) {
    return res.status(400).json({
      error: 'Invalid image file. Use JPEG, PNG, or WebP up to 5 MB.',
    });
  }

  const extension =
    mimeType === 'image/png'
      ? 'png'
      : mimeType === 'image/webp'
        ? 'webp'
        : 'jpg';

  const imagePath = `uploads/${crypto.randomUUID()}.${extension}`;
  const createdAt = Date.now();

  let imageUploaded = false;

  try {
    // Log upload details without exposing image contents or credentials
    console.log('Starting artwork upload:', {
      imagePath,
      imageSize: imageBuffer.length,
      mimeType,
    });

    // Upload image to Supabase Storage
    const { data: uploadedImage, error: uploadError } =
      await supabase.storage
        .from('artworks')
        .upload(imagePath, imageBuffer, {
          contentType: mimeType,
          upsert: false,
          cacheControl: '31536000',
        });

    console.log('Storage upload result:', {
      uploadedImage,
      uploadError,
    });

    if (uploadError) {
      throw uploadError;
    }

    imageUploaded = true;

    // Insert artwork metadata into Supabase database
    const { data: artwork, error: insertError } =
      await supabase
        .from('artworks')
        .insert({
          title: rawTitle,
          set_name: rawSet,
          price_type: priceType,
          aspect,
          color1,
          color2,
          description,
          mime_type: mimeType,
          image_path: imagePath,
          created_at: createdAt,
        })
        .select('id')
        .single();

    if (insertError) {
      throw insertError;
    }

    console.log('Artwork successfully saved:', {
      artworkId: artwork.id,
      imagePath,
    });

    // Return successfully created artwork
    return res.status(201).json({
      customId: artwork.id,
      t: rawTitle,
      s: rawSet,
      p: priceType,
      a: aspect,
      c: [color1, color2],
      d: description,
      img: `/api/artworks/${artwork.id}/image`,
      x: 1,
      createdAt,
    });

  } catch (error) {
    console.error('Artwork upload error:', error);

    // Remove uploaded image if database insertion failed
    if (imageUploaded) {
      try {
        const { error: cleanupError } =
          await supabase.storage
            .from('artworks')
            .remove([imagePath]);

        if (cleanupError) {
          console.error('Image cleanup error:', cleanupError);
        }
      } catch (cleanupException) {
        console.error(
          'Image cleanup exception:',
          cleanupException
        );
      }
    }

    return res.status(500).json({
      error: 'Unable to upload artwork.',
    });
  }
}
