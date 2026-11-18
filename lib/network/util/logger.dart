import 'dart:io';

import 'package:logger/logger.dart';

final _logDir = Directory(
    '${Platform.environment['USERPROFILE'] ?? Platform.environment['HOME']}${Platform.pathSeparator}.proxypin${Platform.pathSeparator}logs')
  ..createSync(recursive: true);

final logger = Logger(
    filter: ProductionFilter()..level = Level.debug,
    output: MultiOutput([
      ConsoleOutput(),
      AdvancedFileOutput(path: _logDir.path, maxFileSizeKB: 2048, maxRotatedFilesCount: 5),
    ]),
    printer: PrettyPrinter(
      methodCount: 0,
      errorMethodCount: 15,
      lineLength: 120,
      colors: true,
      printEmojis: false,
      excludeBox: {Level.info: true, Level.debug: true},
    ));
