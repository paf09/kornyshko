using Microsoft.VisualStudio.TestTools.UnitTesting;

// Сервер использует статический класс Database, поэтому параллельные тесты
// могут конфликтовать из-за общего состояния (путь к SQLite через env var).
[assembly: DoNotParallelize]
