using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Net;

Console.OutputEncoding = Encoding.UTF8;

PrintIntro();

static void PrintIntro()
{
    Console.WriteLine("CTF Scratch Toolkit");
    Console.WriteLine("Use this app when you get a suspicious string, password clue, token, JSON, hash, or hidden text.");
    Console.WriteLine();
    Console.WriteLine("What this app can test:");
    Console.WriteLine("- Common encodings: Base64, Base64 URL-safe, hex, binary, ASCII numbers");
    Console.WriteLine("- Simple ciphers/transforms: reverse text, ROT13, all Caesar shifts");
    Console.WriteLine("- Web-style encodings: URL decode and HTML entity decode");
    Console.WriteLine("- Secret hunting: flags, passwords, secrets, tokens, keys, Base64-looking values, JWT-looking values");
    Console.WriteLine("- Hashing: create MD5/SHA256 hashes and compare candidate passwords against a hash");
    Console.WriteLine("- JSON/JWT: pretty print JSON and decode JWT header/payload");
    Console.WriteLine();
    Console.WriteLine("Useful workflow:");
    Console.WriteLine("1. Paste the suspicious value.");
    Console.WriteLine("2. Start with option 1: Try common decoders.");
    Console.WriteLine("3. If the result still looks encoded, paste the result back in and test again.");
    Console.WriteLine("4. For web challenges, also check browser DevTools: HTML, Sources, Network, cookies, localStorage.");
    Console.WriteLine();
}

while (true)
{
    Console.WriteLine("Paste input, or write exit:");
    var input = Console.ReadLine() ?? "";

    if (input.Equals("exit", StringComparison.OrdinalIgnoreCase))
        break;

    if (string.IsNullOrWhiteSpace(input))
    {
        Console.WriteLine("No input provided.");
        Console.WriteLine();
        continue;
    }

    Console.WriteLine();
    Console.WriteLine("Choose an option:");
    Console.WriteLine("1. Try common decoders");
    Console.WriteLine("2. Try all Caesar shifts");
    Console.WriteLine("3. Search for flags/secrets in text");
    Console.WriteLine("4. Hash input with MD5 and SHA256");
    Console.WriteLine("5. Compare candidates against a hash");
    Console.WriteLine("6. Pretty print JSON");
    Console.WriteLine("7. Decode JWT header and payload");
    Console.WriteLine("8. Exit");
    Console.WriteLine();

    var choice = Console.ReadLine();
    Console.WriteLine();

    switch (choice)
    {
        case "1":
            TryCommonDecoders(input);
            break;

        case "2":
            PrintAllCaesarShifts(input);
            break;

        case "3":
            SearchForSecrets(input);
            break;

        case "4":
            PrintHashes(input);
            break;

        case "5":
            CompareCandidatesAgainstHash(input);
            break;

        case "6":
            PrettyPrintJson(input);
            break;

        case "7":
            DecodeJwt(input);
            break;

        case "8":
            return;

        default:
            Console.WriteLine("Unknown choice.");
            break;
    }

    Console.WriteLine();
    Console.WriteLine(new string('-', 60));
    Console.WriteLine();
}

static void TryCommonDecoders(string input)
{
    var attempts = new Dictionary<string, Func<string, string>>
    {
        ["Base64"] = FromBase64,
        ["Base64 URL-safe"] = FromBase64UrlSafe,
        ["Hex"] = FromHex,
        ["Binary"] = FromBinary,
        ["ASCII numbers"] = FromAsciiNumbers,
        ["Reverse"] = ReverseText,
        ["ROT13"] = Rot13,
        ["URL decode"] = UrlDecode,
        ["HTML entity decode"] = HtmlEntityDecode
    };

    foreach (var attempt in attempts)
    {
        TryPrint(attempt.Key, () => attempt.Value(input));
    }

    Console.WriteLine();
    Console.WriteLine("Tip: If one result still looks encoded, paste that result back in and run this again.");
}

static void TryPrint(string label, Func<string> action)
{
    try
    {
        var result = action();

        if (string.IsNullOrWhiteSpace(result))
            return;

        Console.WriteLine($"[{label}]");
        Console.WriteLine(result);
        Console.WriteLine();
    }
    catch
    {
        // Ignore invalid transformations so the tool stays quick and clean.
    }
}

static string FromBase64(string input)
{
    var clean = input.Trim();
    var bytes = Convert.FromBase64String(clean);
    return Encoding.UTF8.GetString(bytes);
}

static string FromBase64UrlSafe(string input)
{
    var clean = input.Trim()
        .Replace('-', '+')
        .Replace('_', '/');

    while (clean.Length % 4 != 0)
        clean += "=";

    var bytes = Convert.FromBase64String(clean);
    return Encoding.UTF8.GetString(bytes);
}

static string FromHex(string input)
{
    var hex = Regex.Replace(input, "[^0-9a-fA-F]", "");

    if (hex.Length == 0)
        throw new FormatException("No hex found.");

    if (hex.Length % 2 != 0)
        throw new FormatException("Hex needs an even number of characters.");

    var bytes = Enumerable.Range(0, hex.Length / 2)
        .Select(i => Convert.ToByte(hex.Substring(i * 2, 2), 16))
        .ToArray();

    return Encoding.UTF8.GetString(bytes);
}

static string FromBinary(string input)
{
    var clean = Regex.Replace(input, "[^01]", "");

    if (clean.Length == 0)
        throw new FormatException("No binary found.");

    if (clean.Length % 8 != 0)
        throw new FormatException("Binary text usually needs groups of 8 bits.");

    var chars = Enumerable.Range(0, clean.Length / 8)
        .Select(i => clean.Substring(i * 8, 8))
        .Select(b => (char)Convert.ToInt32(b, 2))
        .ToArray();

    return new string(chars);
}

static string FromAsciiNumbers(string input)
{
    // Important: use @"\d+" or "\\d+" in C# strings.
    var numbers = Regex.Matches(input, @"\d+")
        .Select(m => int.Parse(m.Value))
        .ToList();

    if (numbers.Count == 0)
        throw new FormatException("No numbers found.");

    if (numbers.Any(n => n < 0 || n > 255))
        throw new FormatException("ASCII byte values should normally be between 0 and 255.");

    return string.Concat(numbers.Select(n => (char)n));
}

static string ReverseText(string input)
{
    return new string(input.Reverse().ToArray());
}

static string Rot13(string input)
{
    return Caesar(input, 13);
}

static string Caesar(string input, int shift)
{
    return new string(input.Select(c =>
    {
        if (c >= 'a' && c <= 'z')
            return (char)('a' + (c - 'a' + shift + 26) % 26);

        if (c >= 'A' && c <= 'Z')
            return (char)('A' + (c - 'A' + shift + 26) % 26);

        return c;
    }).ToArray());
}

static void PrintAllCaesarShifts(string input)
{
    for (int shift = 1; shift < 26; shift++)
    {
        Console.WriteLine($"Shift {shift,2}: {Caesar(input, shift)}");
    }
}

static string UrlDecode(string input)
{
    return Uri.UnescapeDataString(input);
}

static string HtmlEntityDecode(string input)
{
    return WebUtility.HtmlDecode(input);
}

static void SearchForSecrets(string input)
{
    var patterns = new Dictionary<string, string>
    {
        ["Flag format"] = """(flag|CTF|CGI|picoCTF)\{[^}]+\}""",
        ["Password assignment"] = """password\s*[:=]\s*["']?([^"'\s]+)""",
        ["Secret assignment"] = """secret\s*[:=]\s*["']?([^"'\s]+)""",
        ["Token assignment"] = """token\s*[:=]\s*["']?([^"'\s]+)""",
        ["Key assignment"] = """key\s*[:=]\s*["']?([^"'\s]+)""",
        ["Base64-looking string"] = """[A-Za-z0-9+/]{20,}={0,2}""",
        ["Hex-looking string"] = """\b[0-9a-fA-F]{16,}\b""",
        ["JWT-looking token"] = """eyJ[A-Za-z0-9_\-.]+"""
    };

    var foundAny = false;

    foreach (var pattern in patterns)
    {
        var matches = Regex.Matches(input, pattern.Value, RegexOptions.IgnoreCase);

        if (matches.Count == 0)
            continue;

        foundAny = true;
        Console.WriteLine($"[{pattern.Key}]");

        foreach (Match match in matches)
        {
            Console.WriteLine(match.Value);
        }

        Console.WriteLine();
    }

    if (!foundAny)
        Console.WriteLine("No obvious secrets found with the current patterns.");
}

static void PrintHashes(string input)
{
    Console.WriteLine($"MD5:    {Md5Hash(input)}");
    Console.WriteLine($"SHA256: {Sha256Hash(input)}");
}

static string Md5Hash(string input)
{
    var bytes = MD5.HashData(Encoding.UTF8.GetBytes(input));
    return Convert.ToHexString(bytes).ToLowerInvariant();
}

static string Sha256Hash(string input)
{
    var bytes = SHA256.HashData(Encoding.UTF8.GetBytes(input));
    return Convert.ToHexString(bytes).ToLowerInvariant();
}

static void CompareCandidatesAgainstHash(string targetHash)
{
    targetHash = targetHash.Trim().ToLowerInvariant();

    var candidates = new List<string>
    {
        "password",
        "Password",
        "PASSWORD",
        "password1",
        "password123",
        "password!",
        "admin",
        "admin123",
        "letmein",
        "welcome",
        "secret",
        "secret123",
        "cgi",
        "cgi2026",
        "CGI2026",
        "ctf",
        "ctf2026",
        "CTF2026",
        "developer",
        "code",
        "coding",
        "recruitment",
        "winter",
        "winter2026",
        "summer",
        "summer2026",
        "spring",
        "spring2026"
    };

    var candidateFile = "candidates.txt";

    if (File.Exists(candidateFile))
    {
        candidates.AddRange(
            File.ReadAllLines(candidateFile)
                .Select(x => x.Trim())
                .Where(x => !string.IsNullOrWhiteSpace(x))
        );
    }

    foreach (var candidate in candidates.Distinct())
    {
        if (Md5Hash(candidate) == targetHash)
        {
            Console.WriteLine($"MD5 match found: {candidate}");
            return;
        }

        if (Sha256Hash(candidate) == targetHash)
        {
            Console.WriteLine($"SHA256 match found: {candidate}");
            return;
        }
    }

    Console.WriteLine("No match found in current candidates.");
    Console.WriteLine("Tip: Add more guesses to candidates.txt and try again.");
}

static void PrettyPrintJson(string input)
{
    try
    {
        var parsed = JsonSerializer.Deserialize<JsonElement>(input);

        var pretty = JsonSerializer.Serialize(parsed, new JsonSerializerOptions
        {
            WriteIndented = true
        });

        Console.WriteLine(pretty);
        Console.WriteLine();
        Console.WriteLine("Searching JSON for interesting values...");
        SearchJson(parsed);
    }
    catch (Exception ex)
    {
        Console.WriteLine($"Could not parse JSON: {ex.Message}");
    }
}

static void SearchJson(JsonElement element, string path = "$")
{
    switch (element.ValueKind)
    {
        case JsonValueKind.Object:
            foreach (var property in element.EnumerateObject())
            {
                var propertyName = property.Name;

                if (IsInteresting(propertyName))
                    Console.WriteLine($"Interesting key: {path}.{propertyName}");

                SearchJson(property.Value, $"{path}.{propertyName}");
            }
            break;

        case JsonValueKind.Array:
            var index = 0;
            foreach (var item in element.EnumerateArray())
            {
                SearchJson(item, $"{path}[{index}]");
                index++;
            }
            break;

        case JsonValueKind.String:
            var value = element.GetString() ?? "";

            if (IsInteresting(value))
                Console.WriteLine($"{path}: {value}");

            break;
    }
}

static bool IsInteresting(string value)
{
    var interestingWords = new[]
    {
        "flag",
        "ctf",
        "cgi",
        "password",
        "secret",
        "token",
        "key",
        "admin",
        "hidden",
        "debug"
    };

    return interestingWords.Any(word => value.Contains(word, StringComparison.OrdinalIgnoreCase));
}

static void DecodeJwt(string token)
{
    var parts = token.Split('.');

    if (parts.Length < 2)
    {
        Console.WriteLine("This does not look like a JWT. A JWT usually has three parts separated by dots.");
        return;
    }

    TryPrint("JWT header", () => PrettyJsonFromBase64Url(parts[0]));
    TryPrint("JWT payload", () => PrettyJsonFromBase64Url(parts[1]));

    Console.WriteLine("Note: Decoding a JWT only reads it. It does not prove it is valid or trusted.");
}

static string PrettyJsonFromBase64Url(string value)
{
    var json = FromBase64UrlSafe(value);
    var parsed = JsonSerializer.Deserialize<JsonElement>(json);

    return JsonSerializer.Serialize(parsed, new JsonSerializerOptions
    {
        WriteIndented = true
    });
}
