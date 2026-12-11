
import type { VercelRequest, VercelResponse } from '@vercel/node';
import { supabase } from '../_lib/supabase.js';
import { verifyAdminToken } from '../_lib/auth.js';

export default async function handler(
  req: VercelRequest,
  res: VercelResponse
) {
  if (req.method !== 'DELETE') {
    return res.status(405).json({ error: 'Method not allowed.' });
  }

  if (!verifyAdminToken(req.headers.authorization)) {
    return res.status(401).json({ error: 'Unauthorized.' });
  }

  const rawId = String(req.query.id || '');

  if (!/^\d+$/.test(rawId)) {
    return res.status(400).json({ error: 'Invalid artwork ID.' });
  }

  try {
    const id = Number(rawId);

    const { data: artwork, error: findError } = await supabase
      .from('artworks')
      .select('id, image_path')
      .eq('id', id)
      .maybeSingle();

    if (findError) throw findError;

    if (!artwork) {
      return res.status(404).json({ error: 'Artwork not found.' });
    }

    const { error: deleteError } = await supabase
      .from('artworks')
      .delete()
      .eq('id', id);

    if (deleteError) throw deleteError;

    if (artwork.image_path) {
      const { error: storageError } = await supabase.storage
        .from('artworks')
        .remove([artwork.image_path]);

      if (storageError) {
        console.error('Storage cleanup error:', storageError);
        return res.status(500).json({
          ok: true,
          warning: 'Artwork deleted, but its storage image needs cleanup.',
        });
      }
    }

    return res.status(200).json({ ok: true });
  } catch (error) {
    console.error('Artwork deletion error:', error);
    return res.status(500).json({ error: 'Unable to delete artwork.' });
  }
}
