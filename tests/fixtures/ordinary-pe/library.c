__declspec(dllexport) unsigned receipt_total(unsigned folders, unsigned cartons)
{
    return folders * 125u + cartons * 450u;
}

__declspec(dllexport) unsigned receipt_items(unsigned folders, unsigned cartons)
{
    return folders + cartons;
}
