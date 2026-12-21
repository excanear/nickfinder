using System.Text;
using System.Text.Json;
using NickFinder.Core.Mojang;
using NickFinder.Core.Storage;

namespace NickFinder.Core.Export;

public enum ExportFormat { Txt, Csv, Json }

public static class Exporter
{
    public static void Write(string path, IEnumerable<NickRecord> records, ExportFormat format)
    {
        var list = records.ToList();
        var utf8 = new UTF8Encoding(encoderShouldEmitUTF8Identifier: format == ExportFormat.Csv);
        switch (format)
        {
            case ExportFormat.Txt:
                File.WriteAllLines(path, list.Select(r => r.Name), utf8);
                break;
            case ExportFormat.Csv:
                var sb = new StringBuilder("nick;status;verificado_em;favorito\r\n");
                foreach (var r in list)
                    sb.Append(r.Name).Append(';')
                      .Append(r.Status.ToDisplay()).Append(';')
                      .Append(r.CheckedAt.ToUnixTimeSeconds() == 0 ? "" : r.CheckedAt.ToLocalTime().ToString("yyyy-MM-dd HH:mm")).Append(';')
                      .Append(r.Favorite ? "sim" : "não").Append("\r\n");
                File.WriteAllText(path, sb.ToString(), utf8);
                break;
            case ExportFormat.Json:
                var json = list.Select(r => new
                {
                    nick = r.Name,
                    status = r.Status.ToString(),
                    checkedAt = r.CheckedAt.ToUnixTimeSeconds() == 0 ? (DateTimeOffset?)null : r.CheckedAt,
                    favorite = r.Favorite,
                });
                File.WriteAllText(path, JsonSerializer.Serialize(json, new JsonSerializerOptions { WriteIndented = true }), utf8);
                break;
        }
    }
}
