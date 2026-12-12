program Rich;

{$APPTYPE GUI}

uses
  Winapi.Windows;

const
  Note: AnsiString = 'Delphi UPX inventory: 4 pallets, 9 cartons, 21 folders.';

begin
  OutputDebugStringA(PAnsiChar(Note));
end.
