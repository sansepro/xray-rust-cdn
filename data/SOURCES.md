# Геоданные PRIVATE

Встроенные записи GeoIP и GeoSite в формате protobuf извлечены из категории PRIVATE в geoip.dat и geosite.dat из [Xray-linux-64.zip](https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-linux-64.zip). SHA256 исходного архива — b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82.

Формат записей определён в proto/common/geodata/geodat.proto. Встроенные записи используются при отсутствии соответствующего файла. Путь к собственному каталогу данных задаётся через XRAY_LOCATION_ASSET. Кодовые имена категорий сравниваются без учёта регистра. Обновление внешних файлов применяется при перезапуске.
