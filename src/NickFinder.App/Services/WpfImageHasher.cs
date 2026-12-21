using System.IO;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using NickFinder.Core.Osint;

namespace NickFinder.App.Services;

/// <summary>
/// dHash de 64 bits: reduz a imagem para 9x8 em tons de cinza e compara cada pixel com o vizinho da direita.
/// Fotos iguais em tamanhos e compressões diferentes dão hashes próximos.
/// Usa os decodificadores do Windows (PNG, JPEG, GIF, BMP, TIFF, ICO e WebP quando instalado).
/// </summary>
public sealed class WpfImageHasher : IImageHasher
{
    public ulong? Hash(byte[] image)
    {
        try
        {
            using var stream = new MemoryStream(image);
            var bitmap = new BitmapImage();
            bitmap.BeginInit();
            bitmap.CacheOption = BitmapCacheOption.OnLoad;
            bitmap.CreateOptions = BitmapCreateOptions.IgnoreColorProfile;
            bitmap.DecodePixelWidth = 9;
            bitmap.DecodePixelHeight = 8;
            bitmap.StreamSource = stream;
            bitmap.EndInit();
            bitmap.Freeze();

            var gray = new FormatConvertedBitmap(bitmap, PixelFormats.Gray8, null, 0);
            if (gray.PixelWidth != 9 || gray.PixelHeight != 8) return null;
            var pixels = new byte[9 * 8];
            gray.CopyPixels(pixels, 9, 0);

            ulong hash = 0;
            var bit = 0;
            for (var y = 0; y < 8; y++)
                for (var x = 0; x < 8; x++, bit++)
                    if (pixels[y * 9 + x] > pixels[y * 9 + x + 1]) hash |= 1UL << bit;
            return hash;
        }
        catch (Exception ex) when (ex is NotSupportedException or FileFormatException or ArgumentException or InvalidOperationException or IOException)
        {
            return null;
        }
    }
}
