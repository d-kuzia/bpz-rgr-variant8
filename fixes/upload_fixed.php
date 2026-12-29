<?php
/**
 * Виправлений модуль File Upload для DVWA.
 * Встановлюється замість vulnerabilities/upload/source/{low,medium,high}.php.
 * Усуває CWE-434 / CWE-646 через UploadValidator: білий список розширень,
 * перевірка реального вмісту (getimagesize/finfo), відповідність розширення
 * типу, обмеження розміру та безпечне серверне ім'я.
 */
require_once DVWA_WEB_PAGE_TO_ROOT . 'bpz_lib/upload_validator.php';

if( isset( $_POST[ 'Upload' ] ) ) {
    $validator = new UploadValidator( 100000 );
    $check = $validator->validate( $_FILES[ 'uploaded' ] );

    if( !$check[ 'ok' ] ) {
        $html .= '<pre>' . htmlspecialchars( $check[ 'message' ] ) . '</pre>';
    } else {
        $target_dir  = DVWA_WEB_PAGE_TO_ROOT . 'hackable/uploads/';
        $target_path = $target_dir . $check[ 'stored_name' ]; // випадкове ім'я, незалежне від клієнта

        if( !move_uploaded_file( $_FILES[ 'uploaded' ][ 'tmp_name' ], $target_path ) ) {
            $html .= '<pre>Your image was not uploaded.</pre>';
        } else {
            @chmod( $target_path, 0640 );
            $html .= '<pre>Image stored as ' . htmlspecialchars( $check[ 'stored_name' ] ) . '</pre>';
        }
    }
}
?>
