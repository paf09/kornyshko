using System.Net.Http.Json;
using System.Text;

var client = new HttpClient
{
    BaseAddress = new Uri("http://localhost:5000")
};

string? currentUsername = null;
string? currentPassword = null;

while (true)
{
    Console.WriteLine();
    Console.WriteLine("=== Клиент шифрования (двойная табличная перестановка) ===");
    Console.WriteLine("1. Регистрация");
    Console.WriteLine("2. Вход");
    Console.WriteLine("3. Шифровать текст");
    Console.WriteLine("4. Расшифровать текст");
    Console.WriteLine("5. Показать историю");
    Console.WriteLine("6. Просмотр одной записи");
    Console.WriteLine("7. Редактировать запись истории");
    Console.WriteLine("8. Удалить запись из истории");
    Console.WriteLine("9. Очистить всю историю");
    Console.WriteLine("A. Сменить пароль");
    Console.WriteLine("0. Выход");
    Console.Write("Выберите пункт меню: ");
    var choice = Console.ReadLine();

    switch (choice)
    {
        case "1":
            await RegisterAsync();
            break;
        case "2":
            await LoginAsync();
            break;
        case "3":
            await EncryptAsync();
            break;
        case "4":
            await DecryptAsync();
            break;
        case "5":
            await ShowHistoryAsync();
            break;
        case "6":
            await ShowHistoryItemAsync();
            break;
        case "7":
            await EditHistoryAsync();
            break;
        case "8":
            await DeleteHistoryItemAsync();
            break;
        case "9":
            await ClearHistoryAsync();
            break;
        case "A":
        case "a":
            await ChangePasswordAsync();
            break;
        case "0":
            return;
        default:
            Console.WriteLine("Неизвестный пункт меню.");
            break;
    }
}

async Task EnsureLoggedInAsync()
{
    if (string.IsNullOrEmpty(currentUsername) || string.IsNullOrEmpty(currentPassword))
    {
        Console.WriteLine("Сначала выполните вход.");
        await LoginAsync();
    }
}

async Task RegisterAsync()
{
    Console.Write("Введите имя пользователя: ");
    var username = Console.ReadLine() ?? string.Empty;
    Console.Write("Введите пароль: ");
    var password = ReadPassword();

    var response = await client.PostAsJsonAsync("/register",
        new RegisterRequest(username, password));

    var text = await response.Content.ReadAsStringAsync();
    Console.WriteLine($"Ответ сервера: {text}");
}

async Task LoginAsync()
{
    Console.Write("Введите имя пользователя: ");
    var username = Console.ReadLine() ?? string.Empty;
    Console.Write("Введите пароль: ");
    var password = ReadPassword();

    var response = await client.PostAsJsonAsync("/login",
        new LoginRequest(username, password));

    if (response.IsSuccessStatusCode)
    {
        currentUsername = username;
        currentPassword = password;
        Console.WriteLine("Вход выполнен успешно.");
    }
    else
    {
        var text = await response.Content.ReadAsStringAsync();
        Console.WriteLine($"Ошибка входа: {text}");
    }
}

async Task EncryptAsync()
{
    await EnsureLoggedInAsync();
    if (string.IsNullOrEmpty(currentUsername) || string.IsNullOrEmpty(currentPassword))
    {
        return;
    }

    Console.Write("Введите исходный текст: ");
    var text = Console.ReadLine() ?? string.Empty;
    Console.Write("Введите строковый ключ (для строк): ");
    var rowKey = Console.ReadLine() ?? string.Empty;
    Console.Write("Введите столбцовый ключ (для столбцов): ");
    var columnKey = Console.ReadLine() ?? string.Empty;

    var response = await client.PostAsJsonAsync("/encrypt",
        new EncryptRequest(currentUsername, currentPassword, text, rowKey, columnKey));

    if (!response.IsSuccessStatusCode)
    {
        var error = await response.Content.ReadAsStringAsync();
        Console.WriteLine($"Ошибка шифрования: {error}");
        return;
    }

    var result = await response.Content.ReadFromJsonAsync<EncryptResponse>();
    if (result is not null)
    {
        Console.WriteLine($"Зашифрованный текст: {result.ResultText}");
        Console.WriteLine($"ID записи в истории: {result.HistoryId}");
    }
}

async Task DecryptAsync()
{
    await EnsureLoggedInAsync();
    if (string.IsNullOrEmpty(currentUsername) || string.IsNullOrEmpty(currentPassword))
    {
        return;
    }

    Console.Write("Введите зашифрованный текст: ");
    var text = Console.ReadLine() ?? string.Empty;
    Console.Write("Введите строковый ключ (для строк): ");
    var rowKey = Console.ReadLine() ?? string.Empty;
    Console.Write("Введите столбцовый ключ (для столбцов): ");
    var columnKey = Console.ReadLine() ?? string.Empty;

    var response = await client.PostAsJsonAsync("/decrypt",
        new EncryptRequest(currentUsername, currentPassword, text, rowKey, columnKey));

    if (!response.IsSuccessStatusCode)
    {
        var error = await response.Content.ReadAsStringAsync();
        Console.WriteLine($"Ошибка расшифровки: {error}");
        return;
    }

    var result = await response.Content.ReadFromJsonAsync<EncryptResponse>();
    if (result is not null)
    {
        Console.WriteLine($"Расшифрованный текст: {result.ResultText}");
        Console.WriteLine($"ID записи в истории: {result.HistoryId}");
    }
}

async Task ShowHistoryAsync()
{
    await EnsureLoggedInAsync();
    if (string.IsNullOrEmpty(currentUsername) || string.IsNullOrEmpty(currentPassword))
    {
        return;
    }

    var url = $"/history?username={Uri.EscapeDataString(currentUsername)}&password={Uri.EscapeDataString(currentPassword)}";
    var response = await client.GetAsync(url);
    if (!response.IsSuccessStatusCode)
    {
        var error = await response.Content.ReadAsStringAsync();
        Console.WriteLine($"Ошибка получения истории: {error}");
        return;
    }

    var items = await response.Content.ReadFromJsonAsync<List<HistoryItemDto>>() ?? new List<HistoryItemDto>();
    if (items.Count == 0)
    {
        Console.WriteLine("История пуста.");
        return;
    }

    Console.WriteLine("История запросов:");
    foreach (var item in items)
    {
        Console.WriteLine($"ID: {item.Id}");
        Console.WriteLine($"  Создано: {item.CreatedAt}");
        Console.WriteLine($"  Открытый текст: {item.PlainText}");
        Console.WriteLine($"  Шифртекст:      {item.CipherText}");
        Console.WriteLine($"  Ключи: строки='{item.RowKey}', столбцы='{item.ColumnKey}'");
        Console.WriteLine();
    }
}

async Task ShowHistoryItemAsync()
{
    await EnsureLoggedInAsync();
    if (string.IsNullOrEmpty(currentUsername) || string.IsNullOrEmpty(currentPassword))
        return;

    Console.Write("Введите ID записи: ");
    if (!long.TryParse(Console.ReadLine(), out var id))
    {
        Console.WriteLine("Некорректный ID.");
        return;
    }

    var url = $"/history/{id}?username={Uri.EscapeDataString(currentUsername)}&password={Uri.EscapeDataString(currentPassword)}";
    var response = await client.GetAsync(url);
    if (!response.IsSuccessStatusCode)
    {
        var error = await response.Content.ReadAsStringAsync();
        Console.WriteLine($"Ошибка: {error}");
        return;
    }

    var item = await response.Content.ReadFromJsonAsync<HistoryItemDto>();
    if (item is null)
    {
        Console.WriteLine("Не удалось прочитать данные.");
        return;
    }

    Console.WriteLine($"ID: {item.Id}");
    Console.WriteLine($"Создано: {item.CreatedAt}");
    Console.WriteLine($"Открытый текст: {item.PlainText}");
    Console.WriteLine($"Шифртекст:      {item.CipherText}");
    Console.WriteLine($"Ключи: строки='{item.RowKey}', столбцы='{item.ColumnKey}'");
}

async Task DeleteHistoryItemAsync()
{
    await EnsureLoggedInAsync();
    if (string.IsNullOrEmpty(currentUsername) || string.IsNullOrEmpty(currentPassword))
        return;

    Console.Write("Введите ID записи для удаления: ");
    if (!long.TryParse(Console.ReadLine(), out var id))
    {
        Console.WriteLine("Некорректный ID.");
        return;
    }

    var url = $"/history/{id}?username={Uri.EscapeDataString(currentUsername)}&password={Uri.EscapeDataString(currentPassword)}";
    var response = await client.DeleteAsync(url);
    var text = await response.Content.ReadAsStringAsync();
    Console.WriteLine(response.IsSuccessStatusCode ? text : $"Ошибка: {text}");
}

async Task ClearHistoryAsync()
{
    await EnsureLoggedInAsync();
    if (string.IsNullOrEmpty(currentUsername) || string.IsNullOrEmpty(currentPassword))
        return;

    var url = $"/history?username={Uri.EscapeDataString(currentUsername)}&password={Uri.EscapeDataString(currentPassword)}";
    var response = await client.DeleteAsync(url);
    var text = await response.Content.ReadAsStringAsync();
    Console.WriteLine(response.IsSuccessStatusCode ? text : $"Ошибка: {text}");
}

async Task ChangePasswordAsync()
{
    await EnsureLoggedInAsync();
    if (string.IsNullOrEmpty(currentUsername) || string.IsNullOrEmpty(currentPassword))
        return;

    Console.Write("Текущий пароль: ");
    var current = ReadPassword();
    Console.Write("Новый пароль: ");
    var newPass = ReadPassword();

    var response = await client.PostAsJsonAsync("/change-password",
        new ChangePasswordRequest(currentUsername, current, newPass));

    var text = await response.Content.ReadAsStringAsync();
    if (response.IsSuccessStatusCode)
    {
        currentPassword = newPass;
        Console.WriteLine(text);
    }
    else
    {
        Console.WriteLine($"Ошибка: {text}");
    }
}

async Task EditHistoryAsync()
{
    await EnsureLoggedInAsync();
    if (string.IsNullOrEmpty(currentUsername) || string.IsNullOrEmpty(currentPassword))
    {
        return;
    }

    Console.Write("Введите ID записи для редактирования: ");
    if (!long.TryParse(Console.ReadLine(), out var id))
    {
        Console.WriteLine("Некорректный ID.");
        return;
    }

    Console.Write("Новый открытый текст (оставьте пустым, чтобы не менять): ");
    var newPlain = Console.ReadLine();
    if (string.IsNullOrWhiteSpace(newPlain))
    {
        newPlain = null;
    }

    Console.Write("Новый шифртекст (оставьте пустым, чтобы не менять): ");
    var newCipher = Console.ReadLine();
    if (string.IsNullOrWhiteSpace(newCipher))
    {
        newCipher = null;
    }

    var response = await client.PutAsJsonAsync("/history",
        new EditHistoryRequest(currentUsername, currentPassword, id, newPlain, newCipher));

    var text = await response.Content.ReadAsStringAsync();
    Console.WriteLine($"Ответ сервера: {text}");
}

static string ReadPassword()
{
    var sb = new StringBuilder();
    while (true)
    {
        var key = Console.ReadKey(intercept: true);
        if (key.Key == ConsoleKey.Enter)
        {
            Console.WriteLine();
            break;
        }
        if (key.Key == ConsoleKey.Backspace)
        {
            if (sb.Length > 0)
            {
                sb.Length--;
                Console.Write("\b \b");
            }
            continue;
        }

        sb.Append(key.KeyChar);
        Console.Write("*");
    }

    return sb.ToString();
}

record RegisterRequest(string Username, string Password);

record LoginRequest(string Username, string Password);

record EncryptRequest(string Username, string Password, string Text, string RowKey, string ColumnKey);

record EncryptResponse(long HistoryId, string ResultText);

record HistoryItemDto(long Id, string PlainText, string CipherText, string RowKey, string ColumnKey, string CreatedAt);

record EditHistoryRequest(string Username, string Password, long EntryId, string? NewPlainText, string? NewCipherText);

record ChangePasswordRequest(string Username, string CurrentPassword, string NewPassword);
