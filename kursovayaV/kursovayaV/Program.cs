using System.Security.Cryptography;
using System.Text;
using Microsoft.Data.Sqlite;

var builder = WebApplication.CreateBuilder(args);

// Явно укажем URL сервера, чтобы клиенту было проще подключаться
builder.WebHost.UseUrls("http://localhost:5000");

var app = builder.Build();

// Инициализация базы данных SQLite
Database.Initialize();

app.MapPost("/register", (RegisterRequest request) =>
{
    if (string.IsNullOrWhiteSpace(request.Username) || string.IsNullOrWhiteSpace(request.Password))
    {
        return Results.BadRequest("Имя пользователя и пароль не должны быть пустыми.");
    }

    var existing = Database.GetUserByUsername(request.Username);
    if (existing is not null)
    {
        return Results.BadRequest("Пользователь с таким именем уже существует.");
    }

    var (hash, salt) = AuthService.HashPassword(request.Password);
    Database.CreateUser(request.Username, hash, salt);

    return Results.Ok("Регистрация прошла успешно.");
});

app.MapPost("/login", (LoginRequest request) =>
{
    var user = Database.GetUserByUsername(request.Username);
    if (user is null)
    {
        return Results.BadRequest("Неверное имя пользователя или пароль.");
    }

    if (!AuthService.VerifyPassword(request.Password, user.PasswordHash, user.PasswordSalt))
    {
        return Results.BadRequest("Неверное имя пользователя или пароль.");
    }

    return Results.Ok("Авторизация успешна.");
});

app.MapPost("/encrypt", (EncryptRequest request) =>
{
    var user = Database.GetUserByUsername(request.Username);
    if (user is null || !AuthService.VerifyPassword(request.Password, user.PasswordHash, user.PasswordSalt))
    {
        return Results.BadRequest("Неверное имя пользователя или пароль.");
    }

    if (string.IsNullOrWhiteSpace(request.Text) ||
        string.IsNullOrWhiteSpace(request.RowKey) ||
        string.IsNullOrWhiteSpace(request.ColumnKey))
    {
        return Results.BadRequest("Текст и ключи не должны быть пустыми.");
    }

    var cipherText = DoubleTranspositionCipher.Encrypt(request.Text, request.RowKey, request.ColumnKey);

    var id = Database.AddHistoryEntry(
        user.Id,
        request.Text,
        cipherText,
        request.RowKey,
        request.ColumnKey);

    return Results.Ok(new EncryptResponse(id, cipherText));
});

app.MapPost("/decrypt", (EncryptRequest request) =>
{
    var user = Database.GetUserByUsername(request.Username);
    if (user is null || !AuthService.VerifyPassword(request.Password, user.PasswordHash, user.PasswordSalt))
    {
        return Results.BadRequest("Неверное имя пользователя или пароль.");
    }

    if (string.IsNullOrWhiteSpace(request.Text) ||
        string.IsNullOrWhiteSpace(request.RowKey) ||
        string.IsNullOrWhiteSpace(request.ColumnKey))
    {
        return Results.BadRequest("Текст и ключи не должны быть пустыми.");
    }

    var plainText = DoubleTranspositionCipher.Decrypt(request.Text, request.RowKey, request.ColumnKey);

    var id = Database.AddHistoryEntry(
        user.Id,
        plainText,
        request.Text,
        request.RowKey,
        request.ColumnKey);

    return Results.Ok(new EncryptResponse(id, plainText));
});

app.MapGet("/history", (string username, string password) =>
{
    var user = Database.GetUserByUsername(username);
    if (user is null || !AuthService.VerifyPassword(password, user.PasswordHash, user.PasswordSalt))
    {
        return Results.BadRequest("Неверное имя пользователя или пароль.");
    }

    var entries = Database.GetHistoryForUser(user.Id)
        .Select(h => new HistoryItemDto(
            h.Id,
            h.PlainText,
            h.CipherText,
            h.RowKey,
            h.ColumnKey,
            h.CreatedAt));

    return Results.Ok(entries);
});

app.MapPut("/history", (EditHistoryRequest request) =>
{
    var user = Database.GetUserByUsername(request.Username);
    if (user is null || !AuthService.VerifyPassword(request.Password, user.PasswordHash, user.PasswordSalt))
    {
        return Results.BadRequest("Неверное имя пользователя или пароль.");
    }

    var entry = Database.GetHistoryEntry(request.EntryId);
    if (entry is null || entry.UserId != user.Id)
    {
        return Results.BadRequest("Запись не найдена или не принадлежит пользователю.");
    }

    var newPlain = request.NewPlainText ?? entry.PlainText;
    var newCipher = request.NewCipherText ?? entry.CipherText;

    Database.UpdateHistoryEntry(request.EntryId, newPlain, newCipher);

    return Results.Ok("Запись успешно обновлена.");
});

app.MapGet("/history/{id:long}", (long id, string username, string password) =>
{
    var user = Database.GetUserByUsername(username);
    if (user is null || !AuthService.VerifyPassword(password, user.PasswordHash, user.PasswordSalt))
    {
        return Results.BadRequest("Неверное имя пользователя или пароль.");
    }

    var entry = Database.GetHistoryEntry(id);
    if (entry is null || entry.UserId != user.Id)
    {
        return Results.NotFound("Запись не найдена.");
    }

    return Results.Ok(new HistoryItemDto(
        entry.Id,
        entry.PlainText,
        entry.CipherText,
        entry.RowKey,
        entry.ColumnKey,
        entry.CreatedAt));
});

app.MapDelete("/history/{id:long}", (long id, string username, string password) =>
{
    var user = Database.GetUserByUsername(username);
    if (user is null || !AuthService.VerifyPassword(password, user.PasswordHash, user.PasswordSalt))
    {
        return Results.BadRequest("Неверное имя пользователя или пароль.");
    }

    var entry = Database.GetHistoryEntry(id);
    if (entry is null || entry.UserId != user.Id)
    {
        return Results.NotFound("Запись не найдена.");
    }

    Database.DeleteHistoryEntry(id);
    return Results.Ok("Запись удалена.");
});

app.MapDelete("/history", (string username, string password) =>
{
    var user = Database.GetUserByUsername(username);
    if (user is null || !AuthService.VerifyPassword(password, user.PasswordHash, user.PasswordSalt))
    {
        return Results.BadRequest("Неверное имя пользователя или пароль.");
    }

    Database.DeleteAllHistoryForUser(user.Id);
    return Results.Ok("История очищена.");
});

app.MapPost("/change-password", (ChangePasswordRequest request) =>
{
    if (string.IsNullOrWhiteSpace(request.Username) || string.IsNullOrWhiteSpace(request.CurrentPassword) ||
        string.IsNullOrWhiteSpace(request.NewPassword))
    {
        return Results.BadRequest("Все поля должны быть заполнены.");
    }

    var user = Database.GetUserByUsername(request.Username);
    if (user is null || !AuthService.VerifyPassword(request.CurrentPassword, user.PasswordHash, user.PasswordSalt))
    {
        return Results.BadRequest("Неверное имя пользователя или пароль.");
    }

    var (hash, salt) = AuthService.HashPassword(request.NewPassword);
    Database.UpdateUserPassword(user.Id, hash, salt);

    return Results.Ok("Пароль успешно изменён.");
});

app.Run();

// DTO и вспомогательные классы

record RegisterRequest(string Username, string Password);

record LoginRequest(string Username, string Password);

record EncryptRequest(string Username, string Password, string Text, string RowKey, string ColumnKey);

record EncryptResponse(long HistoryId, string ResultText);

record HistoryItemDto(long Id, string PlainText, string CipherText, string RowKey, string ColumnKey, string CreatedAt);

sealed class User
{
    public long Id { get; init; }
    public string Username { get; init; } = string.Empty;
    public byte[] PasswordHash { get; init; } = Array.Empty<byte>();
    public byte[] PasswordSalt { get; init; } = Array.Empty<byte>();
    public string CreatedAt { get; init; } = string.Empty;
}

sealed class HistoryEntry
{
    public long Id { get; init; }
    public long UserId { get; init; }
    public string PlainText { get; init; } = string.Empty;
    public string CipherText { get; init; } = string.Empty;
    public string RowKey { get; init; } = string.Empty;
    public string ColumnKey { get; init; } = string.Empty;
    public string CreatedAt { get; init; } = string.Empty;
}

static class Database
{
    private static string ConnectionString
    {
        get
        {
            // Для тестов можно подменять путь: KURSOVAYAV_DB_PATH=/tmp/test.db
            var dbPath = Environment.GetEnvironmentVariable("KURSOVAYAV_DB_PATH");
            if (string.IsNullOrWhiteSpace(dbPath))
            {
                dbPath = "app.db";
            }

            return $"Data Source={dbPath}";
        }
    }

    public static void Initialize()
    {
        using var connection = new SqliteConnection(ConnectionString);
        connection.Open();

        var command = connection.CreateCommand();
        command.CommandText = @"
CREATE TABLE IF NOT EXISTS Users (
    Id INTEGER PRIMARY KEY AUTOINCREMENT,
    Username TEXT NOT NULL UNIQUE,
    PasswordHash BLOB NOT NULL,
    PasswordSalt BLOB NOT NULL,
    CreatedAt TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS History (
    Id INTEGER PRIMARY KEY AUTOINCREMENT,
    UserId INTEGER NOT NULL,
    PlainText TEXT NOT NULL,
    CipherText TEXT NOT NULL,
    RowKey TEXT NOT NULL,
    ColumnKey TEXT NOT NULL,
    CreatedAt TEXT NOT NULL,
    FOREIGN KEY(UserId) REFERENCES Users(Id)
);";
        command.ExecuteNonQuery();
    }

    public static void CreateUser(string username, byte[] hash, byte[] salt)
    {
        using var connection = new SqliteConnection(ConnectionString);
        connection.Open();

        using var cmd = connection.CreateCommand();
        cmd.CommandText = @"
INSERT INTO Users (Username, PasswordHash, PasswordSalt, CreatedAt)
VALUES ($username, $hash, $salt, $createdAt);";
        cmd.Parameters.AddWithValue("$username", username);
        cmd.Parameters.AddWithValue("$hash", hash);
        cmd.Parameters.AddWithValue("$salt", salt);
        cmd.Parameters.AddWithValue("$createdAt", DateTime.UtcNow.ToString("O"));
        cmd.ExecuteNonQuery();
    }

    public static User? GetUserByUsername(string username)
    {
        using var connection = new SqliteConnection(ConnectionString);
        connection.Open();

        using var cmd = connection.CreateCommand();
        cmd.CommandText = @"
SELECT Id, Username, PasswordHash, PasswordSalt, CreatedAt
FROM Users
WHERE Username = $username;";
        cmd.Parameters.AddWithValue("$username", username);

        using var reader = cmd.ExecuteReader();
        if (!reader.Read())
        {
            return null;
        }

        return new User
        {
            Id = reader.GetInt64(0),
            Username = reader.GetString(1),
            PasswordHash = (byte[])reader[2],
            PasswordSalt = (byte[])reader[3],
            CreatedAt = reader.GetString(4)
        };
    }

    public static long AddHistoryEntry(long userId, string plainText, string cipherText, string rowKey, string columnKey)
    {
        using var connection = new SqliteConnection(ConnectionString);
        connection.Open();

        using var cmd = connection.CreateCommand();
        cmd.CommandText = @"
INSERT INTO History (UserId, PlainText, CipherText, RowKey, ColumnKey, CreatedAt)
VALUES ($userId, $plainText, $cipherText, $rowKey, $columnKey, $createdAt);
SELECT last_insert_rowid();";
        cmd.Parameters.AddWithValue("$userId", userId);
        cmd.Parameters.AddWithValue("$plainText", plainText);
        cmd.Parameters.AddWithValue("$cipherText", cipherText);
        cmd.Parameters.AddWithValue("$rowKey", rowKey);
        cmd.Parameters.AddWithValue("$columnKey", columnKey);
        cmd.Parameters.AddWithValue("$createdAt", DateTime.UtcNow.ToString("O"));

        var result = cmd.ExecuteScalar();
        return (long)(result ?? 0L);
    }

    public static IEnumerable<HistoryEntry> GetHistoryForUser(long userId)
    {
        using var connection = new SqliteConnection(ConnectionString);
        connection.Open();

        using var cmd = connection.CreateCommand();
        cmd.CommandText = @"
SELECT Id, UserId, PlainText, CipherText, RowKey, ColumnKey, CreatedAt
FROM History
WHERE UserId = $userId
ORDER BY Id DESC;";
        cmd.Parameters.AddWithValue("$userId", userId);

        using var reader = cmd.ExecuteReader();
        while (reader.Read())
        {
            yield return new HistoryEntry
            {
                Id = reader.GetInt64(0),
                UserId = reader.GetInt64(1),
                PlainText = reader.GetString(2),
                CipherText = reader.GetString(3),
                RowKey = reader.GetString(4),
                ColumnKey = reader.GetString(5),
                CreatedAt = reader.GetString(6)
            };
        }
    }

    public static HistoryEntry? GetHistoryEntry(long id)
    {
        using var connection = new SqliteConnection(ConnectionString);
        connection.Open();

        using var cmd = connection.CreateCommand();
        cmd.CommandText = @"
SELECT Id, UserId, PlainText, CipherText, RowKey, ColumnKey, CreatedAt
FROM History
WHERE Id = $id;";
        cmd.Parameters.AddWithValue("$id", id);

        using var reader = cmd.ExecuteReader();
        if (!reader.Read())
        {
            return null;
        }

        return new HistoryEntry
        {
            Id = reader.GetInt64(0),
            UserId = reader.GetInt64(1),
            PlainText = reader.GetString(2),
            CipherText = reader.GetString(3),
            RowKey = reader.GetString(4),
            ColumnKey = reader.GetString(5),
            CreatedAt = reader.GetString(6)
        };
    }

    public static void UpdateHistoryEntry(long id, string newPlainText, string newCipherText)
    {
        using var connection = new SqliteConnection(ConnectionString);
        connection.Open();

        using var cmd = connection.CreateCommand();
        cmd.CommandText = @"
UPDATE History
SET PlainText = $plainText,
    CipherText = $cipherText
WHERE Id = $id;";
        cmd.Parameters.AddWithValue("$plainText", newPlainText);
        cmd.Parameters.AddWithValue("$cipherText", newCipherText);
        cmd.Parameters.AddWithValue("$id", id);
        cmd.ExecuteNonQuery();
    }

    public static void DeleteHistoryEntry(long id)
    {
        using var connection = new SqliteConnection(ConnectionString);
        connection.Open();

        using var cmd = connection.CreateCommand();
        cmd.CommandText = "DELETE FROM History WHERE Id = $id;";
        cmd.Parameters.AddWithValue("$id", id);
        cmd.ExecuteNonQuery();
    }

    public static void DeleteAllHistoryForUser(long userId)
    {
        using var connection = new SqliteConnection(ConnectionString);
        connection.Open();

        using var cmd = connection.CreateCommand();
        cmd.CommandText = "DELETE FROM History WHERE UserId = $userId;";
        cmd.Parameters.AddWithValue("$userId", userId);
        cmd.ExecuteNonQuery();
    }

    public static void UpdateUserPassword(long userId, byte[] hash, byte[] salt)
    {
        using var connection = new SqliteConnection(ConnectionString);
        connection.Open();

        using var cmd = connection.CreateCommand();
        cmd.CommandText = @"
UPDATE Users
SET PasswordHash = $hash, PasswordSalt = $salt
WHERE Id = $userId;";
        cmd.Parameters.AddWithValue("$hash", hash);
        cmd.Parameters.AddWithValue("$salt", salt);
        cmd.Parameters.AddWithValue("$userId", userId);
        cmd.ExecuteNonQuery();
    }
}

static class AuthService
{
    private const int SaltSize = 16;
    private const int KeySize = 32;
    private const int Iterations = 100_000;

    public static (byte[] hash, byte[] salt) HashPassword(string password)
    {
        var salt = RandomNumberGenerator.GetBytes(SaltSize);
        var hash = Rfc2898DeriveBytes.Pbkdf2(
            password,
            salt,
            Iterations,
            HashAlgorithmName.SHA256,
            KeySize);
        return (hash, salt);
    }

    public static bool VerifyPassword(string password, byte[] storedHash, byte[] storedSalt)
    {
        var hash = Rfc2898DeriveBytes.Pbkdf2(
            password,
            storedSalt,
            Iterations,
            HashAlgorithmName.SHA256,
            KeySize);
        return CryptographicOperations.FixedTimeEquals(hash, storedHash);
    }
}

static class DoubleTranspositionCipher
{
    private const int LengthPrefixSize = 4;

    /// <summary>
    /// Шифрует текст. Поддерживает несколько слов и пробелы.
    /// В начало добавляется 4-символьный префикс длины, чтобы при расшифровке корректно обрезать дополнение.
    /// </summary>
    public static string Encrypt(string text, string rowKey, string columnKey)
    {
        var normalized = text.Replace("\r", "");
        var rows = rowKey.Length;
        var cols = columnKey.Length;
        if (rows <= 0 || cols <= 0)
        {
            throw new ArgumentException("Длина ключей должна быть больше нуля.");
        }

        var neededLength = rows * cols;
        if (LengthPrefixSize + normalized.Length > neededLength)
        {
            throw new ArgumentException(
                $"Текст слишком длинный для данных ключей. Нужно не более {neededLength - LengthPrefixSize} символов. " +
                $"Используйте более длинные ключи (произведение длин >= {LengthPrefixSize + normalized.Length}).");
        }

        var lengthPrefix = normalized.Length.ToString("D4");
        var payload = lengthPrefix + normalized;
        var padded = payload.PadRight(neededLength, ' ');

        return Transpose(padded, rows, cols, rowKey, columnKey, encrypt: true);
    }

    /// <summary>
    /// Расшифровывает текст. Читает префикс длины и возвращает только исходный текст.
    /// </summary>
    public static string Decrypt(string cipherText, string rowKey, string columnKey)
    {
        var rows = rowKey.Length;
        var cols = columnKey.Length;
        if (rows <= 0 || cols <= 0)
        {
            throw new ArgumentException("Длина ключей должна быть больше нуля.");
        }

        var neededLength = rows * cols;
        var normalized = cipherText.Replace("\r", "");
        if (normalized.Length < neededLength)
        {
            normalized = normalized.PadRight(neededLength, ' ');
        }
        else if (normalized.Length > neededLength)
        {
            normalized = normalized.Substring(0, neededLength);
        }

        var decrypted = Transpose(normalized, rows, cols, rowKey, columnKey, encrypt: false);
        if (decrypted.Length < LengthPrefixSize)
        {
            throw new ArgumentException("Неверный формат зашифрованных данных.");
        }

        var lengthStr = decrypted.Substring(0, LengthPrefixSize);
        if (!int.TryParse(lengthStr, out var len) || len < 0 || len > decrypted.Length - LengthPrefixSize)
        {
            return decrypted;
        }

        return decrypted.Substring(LengthPrefixSize, len);
    }

    private static string Transpose(string text, int rows, int cols, string rowKey, string columnKey, bool encrypt)
    {
        var matrix = new char[rows, cols];
        var index = 0;
        var rowOrder = GetOrder(rowKey);
        var colOrder = GetOrder(columnKey);

        if (encrypt)
        {
            for (var r = 0; r < rows; r++)
                for (var c = 0; c < cols; c++)
                    matrix[r, c] = text[index++];

            var sb = new StringBuilder();
            foreach (var r in rowOrder)
                foreach (var c in colOrder)
                    sb.Append(matrix[r, c]);
            return sb.ToString();
        }

        index = 0;
        foreach (var r in rowOrder)
            foreach (var c in colOrder)
                matrix[r, c] = text[index++];

        var sb2 = new StringBuilder();
        for (var r = 0; r < rows; r++)
            for (var c = 0; c < cols; c++)
                sb2.Append(matrix[r, c]);
        return sb2.ToString();
    }

    private static int[] GetOrder(string key)
    {
        var indexed = key
            .Select((ch, index) => new { ch, index })
            .OrderBy(x => x.ch)
            .ThenBy(x => x.index)
            .ToArray();

        return indexed.Select(x => x.index).ToArray();
    }
}

record EditHistoryRequest(string Username, string Password, long EntryId, string? NewPlainText, string? NewCipherText);

record ChangePasswordRequest(string Username, string CurrentPassword, string NewPassword);

public partial class Program;

